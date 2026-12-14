// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IAgentRegistryERC8004} from "./interfaces/IAgentRegistryERC8004.sol";

/// @title AgentRegistryERC8004
/// @author WebinStudio (Juhan Lee)
/// @notice Lightweight ERC-8004-compatible AI Agent Identity & Self Protocol Owner-Attestation Registry for Celo.
/// @dev Binds each autonomous agent address to a verified human/entity operator, a Self Protocol ZK nullifier hash,
///      an optional canonical SelfAgentRegistry / ERC-8004 token ID, capability metadata URI, and revocation status.
contract AgentRegistryERC8004 is IAgentRegistryERC8004 {
    // -------------------------------------------------------------------------
    // Custom Errors
    // -------------------------------------------------------------------------
    error ZeroAddress();
    error InvalidNullifierHash();
    error EmptyCapabilityUri();
    error CapabilityUriTooLong(uint256 length, uint256 maxLength);
    error AgentAlreadyRegistered(address agent);
    error AgentNotRegistered(address agent);
    error UnauthorizedOperator(address caller, address expectedOperator);
    error UnauthorizedAdmin(address caller);
    error UnauthorizedAttester(address caller);
    error AgentPermanentlyRevoked(address agent);
    error NullifierAgentCapReached(bytes32 nullifierHash, uint256 cap);
    error InvalidAgentCap(uint256 cap);
    error InvalidScoreDelta(int16 delta);

    // -------------------------------------------------------------------------
    // Constants & Immutable / Admin Config
    // -------------------------------------------------------------------------
    uint256 public constant MAX_CAPABILITY_URI_BYTES = 512;
    int16 public constant MAX_ABS_SCORE_DELTA = 100;

    address public admin;
    address public immutable canonicalSelfRegistry;
    address public immutable canonicalErc8004Registry;

    uint256 public maxAgentsPerNullifier;
    uint256 public nextAgentId = 1;
    uint256 public totalRegisteredAgents;
    uint256 public totalRevokedAgents;

    // -------------------------------------------------------------------------
    // Storage
    // -------------------------------------------------------------------------
    mapping(address => AgentRecord) private _agents;
    mapping(uint256 => address) public agentAddressById;
    mapping(bytes32 => uint256) public activeAgentCountByNullifier;
    mapping(address => bool) public authorizedAttesters;

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------
    event AgentRegistered(
        uint256 indexed agentId,
        address indexed agent,
        address indexed operator,
        bytes32 selfNullifierHash,
        uint256 externalSelfTokenId,
        string capabilityUri
    );

    event AgentCapabilityUpdated(
        uint256 indexed agentId,
        address indexed agent,
        address indexed operator,
        string newCapabilityUri
    );

    event AgentExternalTokenLinked(
        uint256 indexed agentId,
        address indexed agent,
        uint256 externalSelfTokenId
    );

    event AgentActiveStatusChanged(
        uint256 indexed agentId,
        address indexed agent,
        address indexed operator,
        bool active
    );

    event AgentRevoked(
        uint256 indexed agentId,
        address indexed agent,
        address indexed operator,
        bytes32 reasonHash,
        uint64 revokedAt
    );

    event AgentAttestationRecorded(
        uint256 indexed agentId,
        address indexed agent,
        address indexed attester,
        bytes32 evidenceHash,
        int16 scoreDelta,
        int32 newReputationScore
    );

    event AttesterUpdated(address indexed attester, bool allowed);
    event MaxAgentsPerNullifierUpdated(uint256 previousCap, uint256 newCap);
    event AdminTransferred(address indexed previousAdmin, address indexed newAdmin);

    // -------------------------------------------------------------------------
    // Modifiers
    // -------------------------------------------------------------------------
    modifier onlyAdmin() {
        if (msg.sender != admin) revert UnauthorizedAdmin(msg.sender);
        _;
    }

    // -------------------------------------------------------------------------
    // Constructor
    // -------------------------------------------------------------------------
    /// @param _canonicalSelfRegistry Canonical Self Protocol SelfAgentRegistry address on Celo (may be address(0) in local tests).
    /// @param _canonicalErc8004Registry Canonical ERC-8004 Identity Registry address on Celo (may be address(0) in local tests).
    /// @param _maxAgentsPerNullifier Maximum active agents bound to a single Self Protocol human nullifier hash.
    constructor(
        address _canonicalSelfRegistry,
        address _canonicalErc8004Registry,
        uint256 _maxAgentsPerNullifier
    ) {
        if (_maxAgentsPerNullifier == 0) revert InvalidAgentCap(_maxAgentsPerNullifier);
        admin = msg.sender;
        canonicalSelfRegistry = _canonicalSelfRegistry;
        canonicalErc8004Registry = _canonicalErc8004Registry;
        maxAgentsPerNullifier = _maxAgentsPerNullifier;
        authorizedAttesters[msg.sender] = true;
    }

    // -------------------------------------------------------------------------
    // Operator Registration & Lifecycle Functions
    // -------------------------------------------------------------------------

    /// @notice Registers an autonomous AI agent address bound to msg.sender (operator) and a Self Protocol ZK nullifier hash.
    /// @param agent The autonomous agent wallet address.
    /// @param selfNullifierHash Non-zero Self Protocol proof-of-human attestation nullifier hash.
    /// @param externalSelfTokenId Optional canonical SelfAgentRegistry / ERC-8004 NFT token ID (0 if unlinked).
    /// @param capabilityUri Metadata URI describing agent capabilities (ERC-8004 registration JSON).
    /// @return agentId Assigned monotonic ERC-8004 local agent ID.
    function registerAgent(
        address agent,
        bytes32 selfNullifierHash,
        uint256 externalSelfTokenId,
        string calldata capabilityUri
    ) external returns (uint256 agentId) {
        if (agent == address(0)) revert ZeroAddress();
        if (selfNullifierHash == bytes32(0)) revert InvalidNullifierHash();

        uint256 uriLen = bytes(capabilityUri).length;
        if (uriLen == 0) revert EmptyCapabilityUri();
        if (uriLen > MAX_CAPABILITY_URI_BYTES) {
            revert CapabilityUriTooLong(uriLen, MAX_CAPABILITY_URI_BYTES);
        }

        if (_agents[agent].agentId != 0) revert AgentAlreadyRegistered(agent);

        uint256 activeCount = activeAgentCountByNullifier[selfNullifierHash];
        if (activeCount >= maxAgentsPerNullifier) {
            revert NullifierAgentCapReached(selfNullifierHash, maxAgentsPerNullifier);
        }

        agentId = nextAgentId;
        nextAgentId = agentId + 1;
        totalRegisteredAgents += 1;
        activeAgentCountByNullifier[selfNullifierHash] = activeCount + 1;

        uint64 nowTs = uint64(block.timestamp);
        _agents[agent] = AgentRecord({
            agentId: agentId,
            operator: msg.sender,
            selfNullifierHash: selfNullifierHash,
            externalSelfTokenId: externalSelfTokenId,
            registeredAt: nowTs,
            updatedAt: nowTs,
            reputationScore: 0,
            attestationCount: 0,
            active: true,
            revoked: false,
            capabilityUri: capabilityUri
        });
        agentAddressById[agentId] = agent;

        emit AgentRegistered(
            agentId,
            agent,
            msg.sender,
            selfNullifierHash,
            externalSelfTokenId,
            capabilityUri
        );
    }

    /// @notice Updates the ERC-8004 capability URI for an unrevoked agent.
    function updateCapabilityUri(address agent, string calldata newCapabilityUri) external {
        AgentRecord storage rec = _requireOperatorAndNotRevoked(agent);

        uint256 uriLen = bytes(newCapabilityUri).length;
        if (uriLen == 0) revert EmptyCapabilityUri();
        if (uriLen > MAX_CAPABILITY_URI_BYTES) {
            revert CapabilityUriTooLong(uriLen, MAX_CAPABILITY_URI_BYTES);
        }

        rec.capabilityUri = newCapabilityUri;
        rec.updatedAt = uint64(block.timestamp);

        emit AgentCapabilityUpdated(rec.agentId, agent, msg.sender, newCapabilityUri);
    }

    /// @notice Links or updates the canonical SelfAgentRegistry / ERC-8004 token ID for an unrevoked agent.
    function linkExternalSelfToken(address agent, uint256 externalSelfTokenId) external {
        AgentRecord storage rec = _requireOperatorAndNotRevoked(agent);
        rec.externalSelfTokenId = externalSelfTokenId;
        rec.updatedAt = uint64(block.timestamp);

        emit AgentExternalTokenLinked(rec.agentId, agent, externalSelfTokenId);
    }

    /// @notice Temporarily pauses or resumes an unrevoked agent without destroying its identity record.
    function setAgentActive(address agent, bool active) external {
        AgentRecord storage rec = _requireOperatorAndNotRevoked(agent);
        if (rec.active == active) {
            return;
        }

        if (active) {
            uint256 activeCount = activeAgentCountByNullifier[rec.selfNullifierHash];
            if (activeCount >= maxAgentsPerNullifier) {
                revert NullifierAgentCapReached(rec.selfNullifierHash, maxAgentsPerNullifier);
            }
            activeAgentCountByNullifier[rec.selfNullifierHash] = activeCount + 1;
        } else {
            activeAgentCountByNullifier[rec.selfNullifierHash] -= 1;
        }

        rec.active = active;
        rec.updatedAt = uint64(block.timestamp);

        emit AgentActiveStatusChanged(rec.agentId, agent, msg.sender, active);
    }

    /// @notice Permanently revokes an agent address (e.g. key compromise or policy violation). Irreversible.
    function revokeAgent(address agent, bytes32 reasonHash) external {
        AgentRecord storage rec = _requireOperatorAndNotRevoked(agent);

        if (rec.active) {
            activeAgentCountByNullifier[rec.selfNullifierHash] -= 1;
        }

        rec.active = false;
        rec.revoked = true;
        uint64 nowTs = uint64(block.timestamp);
        rec.updatedAt = nowTs;
        totalRevokedAgents += 1;

        emit AgentRevoked(rec.agentId, agent, msg.sender, reasonHash, nowTs);
    }

    // -------------------------------------------------------------------------
    // ERC-8004 Reputation / Validation Attestation Hook
    // -------------------------------------------------------------------------

    /// @notice Records a signed validation or reputation attestation from an authorized verifier (e.g., Vault/Escrow/Oracle).
    function recordAttestation(
        address agent,
        bytes32 evidenceHash,
        int16 scoreDelta
    ) external {
        if (!authorizedAttesters[msg.sender]) revert UnauthorizedAttester(msg.sender);
        if (scoreDelta > MAX_ABS_SCORE_DELTA || scoreDelta < -MAX_ABS_SCORE_DELTA) {
            revert InvalidScoreDelta(scoreDelta);
        }

        AgentRecord storage rec = _agents[agent];
        if (rec.agentId == 0) revert AgentNotRegistered(agent);

        rec.reputationScore += int32(scoreDelta);
        rec.attestationCount += 1;
        rec.updatedAt = uint64(block.timestamp);

        emit AgentAttestationRecorded(
            rec.agentId,
            agent,
            msg.sender,
            evidenceHash,
            scoreDelta,
            rec.reputationScore
        );
    }

    // -------------------------------------------------------------------------
    // Admin Configuration
    // -------------------------------------------------------------------------

    function setAuthorizedAttester(address attester, bool allowed) external onlyAdmin {
        if (attester == address(0)) revert ZeroAddress();
        authorizedAttesters[attester] = allowed;
        emit AttesterUpdated(attester, allowed);
    }

    function setMaxAgentsPerNullifier(uint256 newCap) external onlyAdmin {
        if (newCap == 0) revert InvalidAgentCap(newCap);
        uint256 previous = maxAgentsPerNullifier;
        maxAgentsPerNullifier = newCap;
        emit MaxAgentsPerNullifierUpdated(previous, newCap);
    }

    function transferAdmin(address newAdmin) external onlyAdmin {
        if (newAdmin == address(0)) revert ZeroAddress();
        address previous = admin;
        admin = newAdmin;
        emit AdminTransferred(previous, newAdmin);
    }

    // -------------------------------------------------------------------------
    // View Functions (IAgentRegistryERC8004)
    // -------------------------------------------------------------------------

    function isAgentActive(address agent) external view override returns (bool) {
        AgentRecord storage rec = _agents[agent];
        return rec.agentId != 0 && rec.active && !rec.revoked;
    }

    function isAgentRegistered(address agent) external view override returns (bool) {
        return _agents[agent].agentId != 0;
    }

    function getAgentOperator(address agent) external view override returns (address) {
        return _agents[agent].operator;
    }

    function getAgentNullifier(address agent) external view override returns (bytes32) {
        return _agents[agent].selfNullifierHash;
    }

    function getAgentId(address agent) external view override returns (uint256) {
        return _agents[agent].agentId;
    }

    function getAgentRecord(address agent) external view override returns (AgentRecord memory) {
        return _agents[agent];
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    function _requireOperatorAndNotRevoked(address agent) internal view returns (AgentRecord storage rec) {
        rec = _agents[agent];
        if (rec.agentId == 0) revert AgentNotRegistered(agent);
        if (rec.operator != msg.sender) revert UnauthorizedOperator(msg.sender, rec.operator);
        if (rec.revoked) revert AgentPermanentlyRevoked(agent);
    }
}
