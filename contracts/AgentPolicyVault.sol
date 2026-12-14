// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IERC20Minimal, SafeERC20Minimal} from "./interfaces/IERC20Minimal.sol";
import {IAgentRegistryERC8004} from "./interfaces/IAgentRegistryERC8004.sol";

/// @title AgentPolicyVault
/// @author WebinStudio (Juhan Lee)
/// @notice Non-custodial Celo USDm/cUSD spend-policy vault for autonomous AI agents.
/// @dev Enforces ERC-8004 / Self Protocol active status, per-transaction cap, true rolling 24-hour cap
///      (24 hourly buckets in O(1) bounded gas), recipient allowlisting, monotonic replay nonce,
///      operator emergency freeze, CEI ordering, reentrancy protection, and immutable SpendReceipt events.
contract AgentPolicyVault {
    using SafeERC20Minimal for IERC20Minimal;

    // -------------------------------------------------------------------------
    // Custom Errors
    // -------------------------------------------------------------------------
    error ZeroAddress();
    error ZeroAmount();
    error ReentrancyDetected();
    error AgentNotRegistered(address agent);
    error AgentIdentityInactive(address agent);
    error UnauthorizedOperator(address caller, address expectedOperator);
    error InvalidPolicyCaps(uint256 perTxCap, uint256 epoch24hCap);
    error VaultFrozen(address agent);
    error SpendDisabled(address agent);
    error InvalidNonce(uint256 expectedNonce, uint256 providedNonce);
    error InsufficientVaultBalance(uint256 available, uint256 requested);
    error PerTxCapExceeded(uint256 amount, uint256 perTxCap);
    error Rolling24hCapExceeded(uint256 rollingSpent, uint256 requested, uint256 epoch24hCap);
    error RecipientNotAllowlisted(address agent, address recipient);
    error ArrayLengthMismatch(uint256 recipientsLength, uint256 flagsLength);

    // -------------------------------------------------------------------------
    // Constants & Immutables
    // -------------------------------------------------------------------------
    uint256 public constant HOURS_PER_WINDOW = 24;
    uint256 public constant SECONDS_PER_HOUR = 3600;

    IERC20Minimal public immutable usdmToken;
    IAgentRegistryERC8004 public immutable registry;

    // -------------------------------------------------------------------------
    // Types & Storage
    // -------------------------------------------------------------------------
    struct VaultPolicy {
        uint256 balance;
        uint256 perTxCap;
        uint256 epoch24hCap;
        uint256 nonce;
        uint256 totalSpentLifetime;
        bool allowlistEnforced;
        bool frozen;
    }

    struct HourlyBucket {
        uint64 hourIndex;
        uint256 amount;
    }

    uint256 private _reentrancyLock = 1;
    uint256 public totalVaultedUsdm;

    mapping(address => VaultPolicy) private _vaults;
    mapping(address => mapping(address => bool)) public isRecipientAllowlisted;
    mapping(address => HourlyBucket[24]) private _hourlyBuckets;

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------
    event AgentFunded(
        address indexed agent,
        address indexed funder,
        uint256 amount,
        uint256 newBalance
    );

    event OperatorWithdrew(
        address indexed agent,
        address indexed operator,
        address indexed to,
        uint256 amount,
        uint256 remainingBalance
    );

    event PolicyConfigured(
        address indexed agent,
        address indexed operator,
        uint256 perTxCap,
        uint256 epoch24hCap,
        bool allowlistEnforced
    );

    event RecipientAllowlistUpdated(
        address indexed agent,
        address indexed operator,
        address indexed recipient,
        bool allowed
    );

    event EmergencyFreezeToggled(
        address indexed agent,
        address indexed operator,
        bool frozen
    );

    event SpendReceipt(
        bytes32 indexed receiptHash,
        address indexed agent,
        address indexed recipient,
        address operator,
        uint256 amount,
        uint256 nonce,
        uint256 rolling24hSpent,
        bytes32 resourceHash,
        bytes32 x402RequestId,
        uint64 timestamp
    );

    // -------------------------------------------------------------------------
    // Modifiers
    // -------------------------------------------------------------------------
    modifier nonReentrant() {
        if (_reentrancyLock != 1) revert ReentrancyDetected();
        _reentrancyLock = 2;
        _;
        _reentrancyLock = 1;
    }

    // -------------------------------------------------------------------------
    // Constructor
    // -------------------------------------------------------------------------
    constructor(address _usdmToken, address _registry) {
        if (_usdmToken == address(0) || _registry == address(0)) revert ZeroAddress();
        usdmToken = IERC20Minimal(_usdmToken);
        registry = IAgentRegistryERC8004(_registry);
    }

    // -------------------------------------------------------------------------
    // Operator Policy & Treasury Controls (Non-Custodial)
    // -------------------------------------------------------------------------

    /// @notice Configures per-transaction and rolling 24h USDm spend limits for an agent.
    function configurePolicy(
        address agent,
        uint256 perTxCap,
        uint256 epoch24hCap,
        bool allowlistEnforced
    ) external {
        _requireOperator(agent);
        if (perTxCap > epoch24hCap) revert InvalidPolicyCaps(perTxCap, epoch24hCap);

        VaultPolicy storage vp = _vaults[agent];
        vp.perTxCap = perTxCap;
        vp.epoch24hCap = epoch24hCap;
        vp.allowlistEnforced = allowlistEnforced;

        emit PolicyConfigured(agent, msg.sender, perTxCap, epoch24hCap, allowlistEnforced);
    }

    /// @notice Adds or removes a single allowed recipient for an agent's spend policy.
    function setRecipientAllowlist(address agent, address recipient, bool allowed) external {
        _requireOperator(agent);
        if (recipient == address(0)) revert ZeroAddress();

        isRecipientAllowlisted[agent][recipient] = allowed;
        emit RecipientAllowlistUpdated(agent, msg.sender, recipient, allowed);
    }

    /// @notice Batch updates recipient allowlist entries for an agent.
    function batchSetRecipientAllowlist(
        address agent,
        address[] calldata recipients,
        bool[] calldata allowedFlags
    ) external {
        _requireOperator(agent);
        uint256 len = recipients.length;
        if (len != allowedFlags.length) {
            revert ArrayLengthMismatch(len, allowedFlags.length);
        }

        for (uint256 i = 0; i < len; ) {
            address recipient = recipients[i];
            if (recipient == address(0)) revert ZeroAddress();
            bool allowed = allowedFlags[i];
            isRecipientAllowlisted[agent][recipient] = allowed;
            emit RecipientAllowlistUpdated(agent, msg.sender, recipient, allowed);
            unchecked {
                ++i;
            }
        }
    }

    /// @notice Instant operator kill switch freezing or unfreezing agent spending.
    function setEmergencyFreeze(address agent, bool frozen) external {
        _requireOperator(agent);
        _vaults[agent].frozen = frozen;
        emit EmergencyFreezeToggled(agent, msg.sender, frozen);
    }

    /// @notice Deposits USDm into a registered agent's isolated non-custodial vault balance.
    function fundAgent(address agent, uint256 amount) external nonReentrant {
        if (agent == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        if (!registry.isAgentRegistered(agent)) revert AgentNotRegistered(agent);

        VaultPolicy storage vp = _vaults[agent];
        vp.balance += amount;
        totalVaultedUsdm += amount;

        // Interaction after state updates (CEI)
        usdmToken.safeTransferFrom(msg.sender, address(this), amount);

        emit AgentFunded(agent, msg.sender, amount, vp.balance);
    }

    /// @notice Non-custodial operator withdrawal — always available to the agent's operator even if frozen or revoked.
    function withdrawOperatorFunds(
        address agent,
        address to,
        uint256 amount
    ) external nonReentrant {
        _requireOperator(agent);
        if (to == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();

        VaultPolicy storage vp = _vaults[agent];
        if (amount > vp.balance) revert InsufficientVaultBalance(vp.balance, amount);

        // Effects before interaction (CEI)
        vp.balance -= amount;
        totalVaultedUsdm -= amount;

        usdmToken.safeTransfer(to, amount);

        emit OperatorWithdrew(agent, msg.sender, to, amount, vp.balance);
    }

    // -------------------------------------------------------------------------
    // Autonomous Agent Spend Execution
    // -------------------------------------------------------------------------

    /// @notice Executes a policy-checked USDm payment from the calling agent's vault balance.
    /// @param recipient Target payee address receiving USDm.
    /// @param amount Exact integer amount in USDm wei (18 decimals, zero floating-point).
    /// @param expectedNonce Monotonic replay-protection nonce matching the agent's current vault nonce.
    /// @param resourceHash Keccak256 digest of the paid API endpoint / resource / invoice.
    /// @param x402RequestId Unique x402 payment session or correlation identifier.
    /// @return receiptHash Deterministic cryptographic digest emitted in SpendReceipt.
    function executeSpend(
        address recipient,
        uint256 amount,
        uint256 expectedNonce,
        bytes32 resourceHash,
        bytes32 x402RequestId
    ) external nonReentrant returns (bytes32 receiptHash) {
        address agent = msg.sender;

        // 1. Live ERC-8004 + Self Protocol identity gate (revocation/pause immediately blocks spending)
        if (!registry.isAgentActive(agent)) revert AgentIdentityInactive(agent);

        VaultPolicy storage vp = _vaults[agent];

        // 2. Policy & replay-nonce checks
        if (vp.frozen) revert VaultFrozen(agent);
        if (recipient == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        if (vp.perTxCap == 0 || vp.epoch24hCap == 0) revert SpendDisabled(agent);
        if (expectedNonce != vp.nonce) revert InvalidNonce(vp.nonce, expectedNonce);
        if (amount > vp.perTxCap) revert PerTxCapExceeded(amount, vp.perTxCap);
        if (vp.allowlistEnforced && !isRecipientAllowlisted[agent][recipient]) {
            revert RecipientNotAllowlisted(agent, recipient);
        }
        if (amount > vp.balance) revert InsufficientVaultBalance(vp.balance, amount);

        // 3. True rolling 24-hour cap enforcement (24 circular hourly buckets)
        uint64 currentHour = uint64(block.timestamp / SECONDS_PER_HOUR);
        uint256 rollingSpentBefore = _computeRolling24hSpent(agent, currentHour);
        uint256 rollingSpentAfter = rollingSpentBefore + amount;
        if (rollingSpentAfter > vp.epoch24hCap) {
            revert Rolling24hCapExceeded(rollingSpentBefore, amount, vp.epoch24hCap);
        }

        // 4. Effects (strict CEI before ERC-20 transfer)
        vp.nonce = expectedNonce + 1;
        vp.balance -= amount;
        vp.totalSpentLifetime += amount;
        totalVaultedUsdm -= amount;

        _recordHourlySpend(agent, currentHour, amount);

        receiptHash = _computeAndEmitReceipt(
            agent,
            recipient,
            amount,
            expectedNonce,
            rollingSpentAfter,
            resourceHash,
            x402RequestId
        );

        // 5. External Interaction (last step per CEI)
        usdmToken.safeTransfer(recipient, amount);
    }

    // -------------------------------------------------------------------------
    // View Functions
    // -------------------------------------------------------------------------

    function getVaultPolicy(address agent) external view returns (VaultPolicy memory) {
        return _vaults[agent];
    }

    function getRolling24hSpent(address agent) external view returns (uint256) {
        uint64 currentHour = uint64(block.timestamp / SECONDS_PER_HOUR);
        return _computeRolling24hSpent(agent, currentHour);
    }

    function getRemaining24hAllowance(address agent) external view returns (uint256) {
        VaultPolicy storage vp = _vaults[agent];
        if (vp.frozen || vp.epoch24hCap == 0 || !registry.isAgentActive(agent)) {
            return 0;
        }
        uint64 currentHour = uint64(block.timestamp / SECONDS_PER_HOUR);
        uint256 spent = _computeRolling24hSpent(agent, currentHour);
        uint256 remainingEpoch = spent >= vp.epoch24hCap ? 0 : vp.epoch24hCap - spent;
        return remainingEpoch < vp.balance ? remainingEpoch : vp.balance;
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    function _requireOperator(address agent) internal view {
        if (!registry.isAgentRegistered(agent)) revert AgentNotRegistered(agent);
        address expectedOperator = registry.getAgentOperator(agent);
        if (msg.sender != expectedOperator) {
            revert UnauthorizedOperator(msg.sender, expectedOperator);
        }
    }

    function _recordHourlySpend(address agent, uint64 currentHour, uint256 amount) internal {
        uint256 slot = uint256(currentHour) % HOURS_PER_WINDOW;
        HourlyBucket storage bucket = _hourlyBuckets[agent][slot];
        if (bucket.hourIndex == currentHour) {
            bucket.amount += amount;
        } else {
            bucket.hourIndex = currentHour;
            bucket.amount = amount;
        }
    }

    function _computeAndEmitReceipt(
        address agent,
        address recipient,
        uint256 amount,
        uint256 spendNonce,
        uint256 rollingSpentAfter,
        bytes32 resourceHash,
        bytes32 x402RequestId
    ) internal returns (bytes32 receiptHash) {
        address operator = registry.getAgentOperator(agent);
        uint64 ts = uint64(block.timestamp);
        receiptHash = keccak256(
            abi.encode(
                block.chainid,
                address(this),
                agent,
                recipient,
                amount,
                spendNonce,
                resourceHash,
                x402RequestId,
                ts
            )
        );

        emit SpendReceipt(
            receiptHash,
            agent,
            recipient,
            operator,
            amount,
            spendNonce,
            rollingSpentAfter,
            resourceHash,
            x402RequestId,
            ts
        );
    }

    function _computeRolling24hSpent(
        address agent,
        uint64 currentHour
    ) internal view returns (uint256 total) {
        HourlyBucket[24] storage buckets = _hourlyBuckets[agent];
        for (uint256 i = 0; i < HOURS_PER_WINDOW; ) {
            HourlyBucket storage b = buckets[i];
            if (b.amount != 0 && b.hourIndex <= currentHour && (currentHour - b.hourIndex) < HOURS_PER_WINDOW) {
                total += b.amount;
            }
            unchecked {
                ++i;
            }
        }
    }
}
