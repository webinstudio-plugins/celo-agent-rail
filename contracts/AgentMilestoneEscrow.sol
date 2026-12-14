// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IERC20Minimal, SafeERC20Minimal} from "./interfaces/IERC20Minimal.sol";
import {IAgentRegistryERC8004} from "./interfaces/IAgentRegistryERC8004.sol";

/// @title AgentMilestoneEscrow
/// @author WebinStudio (Juhan Lee)
/// @notice Hash-locked and arbiter-protected Celo USDm milestone escrow for agent-to-agent and agent-to-human tasks.
/// @dev Enforces exact 1-wei integer conservation (0 dust across all settlements and dispute splits),
///      cryptographic deliverable hash-lock verification, anti-ghosting timeout release, CEI ordering, and reentrancy guard.
contract AgentMilestoneEscrow {
    using SafeERC20Minimal for IERC20Minimal;

    // -------------------------------------------------------------------------
    // Custom Errors
    // -------------------------------------------------------------------------
    error ZeroAddress();
    error ZeroAmount();
    error SelfEscrowNotAllowed();
    error ReentrancyDetected();
    error InvalidDeliverableHash();
    error InvalidDeadline(uint64 deadline, uint64 currentTimestamp);
    error InvalidReviewWindow(uint64 windowSeconds, uint64 minWindow, uint64 maxWindow);
    error WorkerAgentInactive(address worker);
    error EscrowNotFound(uint256 escrowId);
    error InvalidEscrowStatus(uint256 escrowId, EscrowStatus currentStatus, EscrowStatus expectedStatus);
    error UnauthorizedCaller(address caller);
    error DeliveryDeadlinePassed(uint64 deadline, uint64 currentTimestamp);
    error DeliveryDeadlineNotReached(uint64 deadline, uint64 currentTimestamp);
    error ReviewWindowNotElapsed(uint64 unlockTime, uint64 currentTimestamp);
    error ReviewWindowElapsed(uint64 unlockTime, uint64 currentTimestamp);
    error DeliverableHashMismatch(bytes32 expectedHash, bytes32 actualHash);
    error InvalidSplitAmount(uint256 workerAmount, uint256 totalAmount);
    error ProofUriTooLong(uint256 length, uint256 maxLength);

    // -------------------------------------------------------------------------
    // Constants & Immutables
    // -------------------------------------------------------------------------
    uint64 public constant MIN_REVIEW_WINDOW = 1 hours;
    uint64 public constant MAX_REVIEW_WINDOW = 30 days;
    uint256 public constant MAX_PROOF_URI_BYTES = 512;

    IERC20Minimal public immutable usdmToken;
    IAgentRegistryERC8004 public immutable registry;

    // -------------------------------------------------------------------------
    // Types & Storage
    // -------------------------------------------------------------------------
    enum EscrowStatus {
        None,
        Funded,
        Delivered,
        Disputed,
        Released,
        Refunded,
        Resolved
    }

    struct MilestoneEscrow {
        address payer;
        address worker;
        address arbiter;
        uint256 amount;
        uint256 releasedToWorker;
        uint256 refundedToPayer;
        bytes32 deliverableHashLock;
        bytes32 submittedPreimage;
        uint64 createdAt;
        uint64 deliveryDeadline;
        uint64 reviewWindowSeconds;
        uint64 submittedAt;
        EscrowStatus status;
        bool requireRegisteredWorker;
        string proofUri;
    }

    uint256 private _reentrancyLock = 1;
    uint256 public nextEscrowId = 1;
    uint256 public totalEscrowedUsdm;

    mapping(uint256 => MilestoneEscrow) private _escrows;

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------
    event EscrowCreated(
        uint256 indexed escrowId,
        address indexed payer,
        address indexed worker,
        address arbiter,
        uint256 amount,
        bytes32 deliverableHashLock,
        uint64 deliveryDeadline,
        uint64 reviewWindowSeconds,
        bool requireRegisteredWorker
    );

    event DeliverableSubmitted(
        uint256 indexed escrowId,
        address indexed worker,
        bytes32 submittedPreimage,
        string proofUri,
        uint64 submittedAt,
        uint64 antiGhostingUnlockAt
    );

    event MilestoneReleased(
        uint256 indexed escrowId,
        address indexed worker,
        uint256 amount,
        bool viaAntiGhostingTimeout,
        uint64 settledAt
    );

    event MilestoneRefunded(
        uint256 indexed escrowId,
        address indexed payer,
        uint256 amount,
        uint64 settledAt
    );

    event DisputeOpened(
        uint256 indexed escrowId,
        address indexed openedBy,
        bytes32 reasonHash,
        uint64 openedAt
    );

    event DisputeResolved(
        uint256 indexed escrowId,
        address indexed arbiter,
        uint256 workerAmount,
        uint256 payerRefundAmount,
        bytes32 resolutionHash,
        uint64 resolvedAt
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
    // Escrow Lifecycle
    // -------------------------------------------------------------------------

    /// @notice Creates and funds a hash-locked USDm milestone escrow.
    /// @param worker Recipient agent or human address completing the milestone.
    /// @param arbiter Neutral dispute resolution address.
    /// @param amount Exact integer USDm wei to lock (18 decimals, zero dust).
    /// @param deliverableHashLock Expected keccak256(abi.encodePacked(secretPreimage)) proving task output delivery.
    /// @param deliveryDeadline Unix timestamp before which worker must submit the matching preimage.
    /// @param reviewWindowSeconds Review grace period after delivery before anti-ghosting timeout release unlocks.
    /// @param requireRegisteredWorker If true, requires worker to be an active ERC-8004 / Self-attested agent.
    /// @return escrowId Assigned monotonic escrow ID.
    function createEscrow(
        address worker,
        address arbiter,
        uint256 amount,
        bytes32 deliverableHashLock,
        uint64 deliveryDeadline,
        uint64 reviewWindowSeconds,
        bool requireRegisteredWorker
    ) external nonReentrant returns (uint256 escrowId) {
        if (worker == address(0) || arbiter == address(0)) revert ZeroAddress();
        if (worker == msg.sender) revert SelfEscrowNotAllowed();
        if (amount == 0) revert ZeroAmount();
        if (deliverableHashLock == bytes32(0)) revert InvalidDeliverableHash();

        uint64 nowTs = uint64(block.timestamp);
        if (deliveryDeadline <= nowTs) revert InvalidDeadline(deliveryDeadline, nowTs);
        if (reviewWindowSeconds < MIN_REVIEW_WINDOW || reviewWindowSeconds > MAX_REVIEW_WINDOW) {
            revert InvalidReviewWindow(reviewWindowSeconds, MIN_REVIEW_WINDOW, MAX_REVIEW_WINDOW);
        }
        if (requireRegisteredWorker && !registry.isAgentActive(worker)) {
            revert WorkerAgentInactive(worker);
        }

        escrowId = nextEscrowId;
        nextEscrowId = escrowId + 1;
        totalEscrowedUsdm += amount;

        _escrows[escrowId] = MilestoneEscrow({
            payer: msg.sender,
            worker: worker,
            arbiter: arbiter,
            amount: amount,
            releasedToWorker: 0,
            refundedToPayer: 0,
            deliverableHashLock: deliverableHashLock,
            submittedPreimage: bytes32(0),
            createdAt: nowTs,
            deliveryDeadline: deliveryDeadline,
            reviewWindowSeconds: reviewWindowSeconds,
            submittedAt: 0,
            status: EscrowStatus.Funded,
            requireRegisteredWorker: requireRegisteredWorker,
            proofUri: ""
        });

        // External interaction after state effects (CEI)
        usdmToken.safeTransferFrom(msg.sender, address(this), amount);

        emit EscrowCreated(
            escrowId,
            msg.sender,
            worker,
            arbiter,
            amount,
            deliverableHashLock,
            deliveryDeadline,
            reviewWindowSeconds,
            requireRegisteredWorker
        );
    }

    /// @notice Worker submits the cryptographic hash-lock preimage and proof URI before deliveryDeadline.
    function submitDeliverable(
        uint256 escrowId,
        bytes32 preimage,
        string calldata proofUri
    ) external {
        MilestoneEscrow storage e = _requireEscrow(escrowId);
        if (e.status != EscrowStatus.Funded) {
            revert InvalidEscrowStatus(escrowId, e.status, EscrowStatus.Funded);
        }
        if (msg.sender != e.worker) revert UnauthorizedCaller(msg.sender);

        uint64 nowTs = uint64(block.timestamp);
        if (nowTs > e.deliveryDeadline) revert DeliveryDeadlinePassed(e.deliveryDeadline, nowTs);

        if (bytes(proofUri).length > MAX_PROOF_URI_BYTES) {
            revert ProofUriTooLong(bytes(proofUri).length, MAX_PROOF_URI_BYTES);
        }

        bytes32 computedHash = keccak256(abi.encodePacked(preimage));
        if (computedHash != e.deliverableHashLock) {
            revert DeliverableHashMismatch(e.deliverableHashLock, computedHash);
        }

        e.submittedPreimage = preimage;
        e.submittedAt = nowTs;
        e.proofUri = proofUri;
        e.status = EscrowStatus.Delivered;

        emit DeliverableSubmitted(
            escrowId,
            msg.sender,
            preimage,
            proofUri,
            nowTs,
            nowTs + e.reviewWindowSeconds
        );
    }

    /// @notice Payer approves the delivered milestone and releases 100% of locked USDm to the worker.
    function approveAndRelease(uint256 escrowId) external nonReentrant {
        MilestoneEscrow storage e = _requireEscrow(escrowId);
        if (e.status != EscrowStatus.Delivered) {
            revert InvalidEscrowStatus(escrowId, e.status, EscrowStatus.Delivered);
        }
        if (msg.sender != e.payer) revert UnauthorizedCaller(msg.sender);

        uint256 payout = e.amount;
        e.status = EscrowStatus.Released;
        e.releasedToWorker = payout;
        totalEscrowedUsdm -= payout;

        emit MilestoneReleased(escrowId, e.worker, payout, false, uint64(block.timestamp));

        usdmToken.safeTransfer(e.worker, payout);
    }

    /// @notice Anti-ghosting protection: releases 100% of locked USDm to worker after reviewWindowSeconds elapse with no dispute.
    function claimAntiGhostingRelease(uint256 escrowId) external nonReentrant {
        MilestoneEscrow storage e = _requireEscrow(escrowId);
        if (e.status != EscrowStatus.Delivered) {
            revert InvalidEscrowStatus(escrowId, e.status, EscrowStatus.Delivered);
        }

        uint64 unlockTime = e.submittedAt + e.reviewWindowSeconds;
        uint64 nowTs = uint64(block.timestamp);
        if (nowTs < unlockTime) revert ReviewWindowNotElapsed(unlockTime, nowTs);

        uint256 payout = e.amount;
        e.status = EscrowStatus.Released;
        e.releasedToWorker = payout;
        totalEscrowedUsdm -= payout;

        emit MilestoneReleased(escrowId, e.worker, payout, true, nowTs);

        usdmToken.safeTransfer(e.worker, payout);
    }

    /// @notice Reclaims 100% of locked USDm to payer if worker failed to deliver before deliveryDeadline.
    function claimDeliveryTimeoutRefund(uint256 escrowId) external nonReentrant {
        MilestoneEscrow storage e = _requireEscrow(escrowId);
        if (e.status != EscrowStatus.Funded) {
            revert InvalidEscrowStatus(escrowId, e.status, EscrowStatus.Funded);
        }
        if (msg.sender != e.payer) revert UnauthorizedCaller(msg.sender);

        uint64 nowTs = uint64(block.timestamp);
        if (nowTs <= e.deliveryDeadline) revert DeliveryDeadlineNotReached(e.deliveryDeadline, nowTs);

        uint256 refund = e.amount;
        e.status = EscrowStatus.Refunded;
        e.refundedToPayer = refund;
        totalEscrowedUsdm -= refund;

        emit MilestoneRefunded(escrowId, e.payer, refund, nowTs);

        usdmToken.safeTransfer(e.payer, refund);
    }

    /// @notice Payer or worker opens a dispute while Funded or during the Delivered review window.
    function openDispute(uint256 escrowId, bytes32 reasonHash) external {
        MilestoneEscrow storage e = _requireEscrow(escrowId);
        if (msg.sender != e.payer && msg.sender != e.worker) {
            revert UnauthorizedCaller(msg.sender);
        }

        if (e.status == EscrowStatus.Delivered) {
            uint64 unlockTime = e.submittedAt + e.reviewWindowSeconds;
            uint64 nowTs = uint64(block.timestamp);
            if (nowTs >= unlockTime) revert ReviewWindowElapsed(unlockTime, nowTs);
        } else if (e.status != EscrowStatus.Funded) {
            revert InvalidEscrowStatus(escrowId, e.status, EscrowStatus.Delivered);
        }

        e.status = EscrowStatus.Disputed;

        emit DisputeOpened(escrowId, msg.sender, reasonHash, uint64(block.timestamp));
    }

    /// @notice Arbiter resolves a disputed escrow with exact 1-wei conservation: workerAmount + payerRefund == totalAmount.
    function resolveDispute(
        uint256 escrowId,
        uint256 workerAmount,
        bytes32 resolutionHash
    ) external nonReentrant {
        MilestoneEscrow storage e = _requireEscrow(escrowId);
        if (e.status != EscrowStatus.Disputed) {
            revert InvalidEscrowStatus(escrowId, e.status, EscrowStatus.Disputed);
        }
        if (msg.sender != e.arbiter) revert UnauthorizedCaller(msg.sender);

        uint256 total = e.amount;
        if (workerAmount > total) revert InvalidSplitAmount(workerAmount, total);

        uint256 payerRefund = total - workerAmount;

        // Strict CEI state effects before external ERC-20 transfers
        e.status = EscrowStatus.Resolved;
        e.releasedToWorker = workerAmount;
        e.refundedToPayer = payerRefund;
        totalEscrowedUsdm -= total;

        emit DisputeResolved(
            escrowId,
            msg.sender,
            workerAmount,
            payerRefund,
            resolutionHash,
            uint64(block.timestamp)
        );

        if (workerAmount > 0) {
            usdmToken.safeTransfer(e.worker, workerAmount);
        }
        if (payerRefund > 0) {
            usdmToken.safeTransfer(e.payer, payerRefund);
        }
    }

    // -------------------------------------------------------------------------
    // View Functions
    // -------------------------------------------------------------------------

    function getEscrow(uint256 escrowId) external view returns (MilestoneEscrow memory) {
        return _requireEscrow(escrowId);
    }

    /// @notice Returns whether an escrow's settlement conserves every single wei (released + refunded == amount).
    function verifyConservation(uint256 escrowId) external view returns (bool) {
        MilestoneEscrow storage e = _requireEscrow(escrowId);
        if (
            e.status == EscrowStatus.Released ||
            e.status == EscrowStatus.Refunded ||
            e.status == EscrowStatus.Resolved
        ) {
            return (e.releasedToWorker + e.refundedToPayer) == e.amount;
        }
        return (e.releasedToWorker == 0 && e.refundedToPayer == 0);
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    function _requireEscrow(uint256 escrowId) internal view returns (MilestoneEscrow storage e) {
        e = _escrows[escrowId];
        if (e.status == EscrowStatus.None) revert EscrowNotFound(escrowId);
    }
}
