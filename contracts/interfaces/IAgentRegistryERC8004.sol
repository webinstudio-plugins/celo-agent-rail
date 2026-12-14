// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title IAgentRegistryERC8004
/// @notice ERC-8004-compatible AI Agent Identity & Self Protocol Owner-Attestation Registry interface.
interface IAgentRegistryERC8004 {
    struct AgentRecord {
        uint256 agentId;
        address operator;
        bytes32 selfNullifierHash;
        uint256 externalSelfTokenId;
        uint64 registeredAt;
        uint64 updatedAt;
        int32 reputationScore;
        uint32 attestationCount;
        bool active;
        bool revoked;
        string capabilityUri;
    }

    function isAgentActive(address agent) external view returns (bool);
    function isAgentRegistered(address agent) external view returns (bool);
    function getAgentOperator(address agent) external view returns (address);
    function getAgentNullifier(address agent) external view returns (bytes32);
    function getAgentId(address agent) external view returns (uint256);
    function getAgentRecord(address agent) external view returns (AgentRecord memory);
}
