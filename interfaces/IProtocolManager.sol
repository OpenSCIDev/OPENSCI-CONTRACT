// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title IProtocolManager
 * @notice Protocol management interface - manages protocol registration, updates, deactivation, and signing
 * @dev Each protocolId is globally unique and belongs to a specific business contract.
 *      Sign records are associated with both idaTokenId and TBA wallet, supporting two query methods.
 *      Protocols support version updates and deactivation; only active protocols can be signed.
 */
interface IProtocolManager {

    // ============ Structs ============

    /// @notice Protocol information
    struct Protocol {
        address owner;           // Owning business contract address
        string uri;              // Protocol content URI (IPFS/Arweave)
        uint256 createdAt;       // Creation time
        uint256 updatedAt;       // Last update time
        uint32 version;          // Version number, starts at 1, increments on each update
        bool isActive;           // Whether active; false means deactivated
    }

    /// @notice EIP-712 signature data structure
    /// @dev chainId is handled in the EIP-712 domain separator to prevent cross-chain replay.
    ///      tbaWallet is automatically obtained from the IDA contract and does not need to be included in the signature data.
    struct ProtocolEip712 {
        uint256 idaTokenId;   // IDA Token ID
        uint256 protocolId;   // Protocol ID
        string protocolUri;   // Protocol content URI (corresponds to Protocol.uri, used to verify the signed protocol version)
        uint256 nonce;        // Anti-replay nonce
        uint256 deadline;     // Signature expiration timestamp
    }

    /// @notice Sign record
    struct SignRecord {
        uint256 idaTokenId;      // IDA Token ID
        address tbaWallet;       // TBA wallet address
        uint256 protocolId;      // Protocol ID
        uint256 sbtTokenId;      // Issued SBT tokenId
        uint256 signedAt;        // Signing time
        string signatureURI;     // Signature credential URI
    }

    // ============ Events ============

    /// @notice Protocol registered event
    event ProtocolRegistered(
        uint256 indexed protocolId,
        address indexed owner,
        string uri
    );

    /// @notice Protocol signed event
    event ProtocolSigned(
        uint256 indexed idaTokenId,
        address indexed tbaWallet,
        uint256 indexed protocolId,
        uint256 sbtTokenId,
        string signatureURI
    );

    /// @notice Protocol updated event
    event ProtocolUpdated(
        uint256 indexed protocolId,
        string newUri,
        uint32 version
    );

    /// @notice Protocol deactivated event
    event ProtocolDeactivated(uint256 indexed protocolId);

    /// @notice Protocol activated event
    event ProtocolActivated(uint256 indexed protocolId);

    /// @notice ProtocolSBT contract address updated event
    event ProtocolSBTUpdated(address indexed oldAddress, address indexed newAddress);

    // ============ Errors ============

    /// @notice Protocol already exists
    error ProtocolAlreadyExists(uint256 protocolId);

    /// @notice Protocol not found
    error ProtocolNotFound(uint256 protocolId);

    /// @notice No permission to operate this protocol
    error NotProtocolOwner(uint256 protocolId, address caller);

    /// @notice Already signed this protocol
    error AlreadySigned(uint256 idaTokenId, uint256 protocolId);

    /// @notice Invalid address
    error InvalidAddress();

    /// @notice Invalid URI
    error InvalidURI();

    /// @notice Array length mismatch
    error ArrayLengthMismatch();

    /// @notice Signature expired
    error SignatureExpired(uint256 deadline, uint256 currentTime);

    /// @notice Nonce already used
    error NonceAlreadyUsed(uint256 nonce);

    /// @notice Invalid signature
    error InvalidSignature();

    /// @notice Protocol is deactivated
    error ProtocolNotActive(uint256 protocolId);

    /// @notice Protocol is already active
    error ProtocolAlreadyActive(uint256 protocolId);

    /// @notice Protocol URI mismatch (protocolUri in signature does not match current protocol URI)
    error ProtocolUriMismatch(uint256 protocolId, string expected, string actual);

    /// @notice SBT contract has not granted MINTER_ROLE
    error MinterRoleNotGranted(address sbtAddress);

    // ============ Protocol Management (called by business contracts) ============

    /**
     * @notice Register a new protocol
     * @dev Only callable by ADMIN_ROLE. protocolId is bound to the business contract. Defaults to active with version=1.
     * @param protocolId Protocol ID (globally unique)
     * @param businessContract Business contract address (protocol owner)
     * @param uri Protocol content URI
     */
    function registerProtocol(uint256 protocolId, address businessContract, string calldata uri) external;

    /**
     * @notice Update protocol URI
     * @dev Only callable by the owning business contract. Version auto-increments.
     * @param protocolId Protocol ID
     * @param newUri New protocol content URI
     */
    function updateProtocol(uint256 protocolId, string calldata newUri) external;

    /**
     * @notice Deactivate a protocol
     * @dev Only callable by the owning business contract. Deactivated protocols cannot be signed.
     * @param protocolId Protocol ID
     */
    function deactivateProtocol(uint256 protocolId) external;

    /**
     * @notice Activate a protocol
     * @dev Only callable by the owning business contract. Re-activates a deactivated protocol.
     * @param protocolId Protocol ID
     */
    function activateProtocol(uint256 protocolId) external;

    // ============ Protocol Signing (called by business contracts) ============

    /**
     * @notice Sign a protocol
     * @dev Only callable by the owning business contract. Protocol must be active.
     * @param idaTokenId IDA Token ID
     * @param tbaWallet TBA wallet address
     * @param protocolId Protocol ID
     * @param signatureURI Signature credential URI
     * @return sbtTokenId Issued SBT tokenId
     */
    function signProtocol(
        uint256 idaTokenId,
        address tbaWallet,
        uint256 protocolId,
        string calldata signatureURI
    ) external returns (uint256 sbtTokenId);

    // ============ Query by idaTokenId ============

    /**
     * @notice Get all sign records by idaTokenId
     * @dev Ordered by signing time (signedAt) ascending
     * @param idaTokenId IDA Token ID
     * @return Sign record array
     */
    function getSignRecordsByIDA(uint256 idaTokenId) external view returns (SignRecord[] memory);

    /**
     * @notice Get signed protocol IDs by idaTokenId
     * @dev Ordered by signing time ascending
     * @param idaTokenId IDA Token ID
     * @return Protocol ID array
     */
    function getSignedProtocolsByIDA(uint256 idaTokenId) external view returns (uint256[] memory);

    /**
     * @notice Check if an IDA has signed a specific protocol
     * @param idaTokenId IDA Token ID
     * @param protocolId Protocol ID
     * @return Whether signed
     */
    function hasSignedProtocolByIDA(uint256 idaTokenId, uint256 protocolId) external view returns (bool);

    /**
     * @notice Get a specific protocol sign record for an IDA
     * @param idaTokenId IDA Token ID
     * @param protocolId Protocol ID
     * @return Sign record
     */
    function getSignRecordByIDA(uint256 idaTokenId, uint256 protocolId) external view returns (SignRecord memory);

    /**
     * @notice Check if an IDA has completed all protocol signings required by a business contract
     * @dev Only checks active protocols
     * @param idaTokenId IDA Token ID
     * @param contractAddress Business contract address
     * @return Whether all completed
     */
    function hasCompletedAllProtocolsByIDA(uint256 idaTokenId, address contractAddress) external view returns (bool);

    /**
     * @notice Get unsigned protocols for an IDA (for a specific business contract)
     * @dev Only returns active and unsigned protocols, ordered by protocolId ascending
     * @param idaTokenId IDA Token ID
     * @param contractAddress Business contract address
     * @return Unsigned protocol ID array
     */
    function getUnsignedProtocolsByIDA(uint256 idaTokenId, address contractAddress) external view returns (uint256[] memory);

    // ============ Query by TBA Wallet ============

    /**
     * @notice Get all sign records by TBA wallet
     * @dev Ordered by signing time (signedAt) ascending
     * @param tbaWallet TBA wallet address
     * @return Sign record array
     */
    function getSignRecordsByTBA(address tbaWallet) external view returns (SignRecord[] memory);

    /**
     * @notice Check if a TBA wallet has signed a specific protocol
     * @param tbaWallet TBA wallet address
     * @param protocolId Protocol ID
     * @return Whether signed
     */
    function hasSignedProtocolByTBA(address tbaWallet, uint256 protocolId) external view returns (bool);

    // ============ Protocol Queries ============

    /**
     * @notice Get protocol information
     * @param protocolId Protocol ID
     * @return Protocol information
     */
    function getProtocol(uint256 protocolId) external view returns (Protocol memory);

    /**
     * @notice Check if a protocol exists
     * @param protocolId Protocol ID
     * @return Whether it exists
     */
    function protocolExists(uint256 protocolId) external view returns (bool);

    /**
     * @notice Get all protocol IDs registered by a business contract
     * @dev Ordered by creation time (createdAt) ascending
     * @param contractAddress Business contract address
     * @return Protocol ID array
     */
    function getProtocolsByOwner(address contractAddress) external view returns (uint256[] memory);

    /**
     * @notice Get all protocol details registered by a business contract
     * @dev Ordered by creation time (createdAt) ascending
     * @param contractAddress Business contract address
     * @return Protocol information array
     */
    function getProtocolDetailsByOwner(address contractAddress) external view returns (Protocol[] memory);

    /**
     * @notice Get all active protocol IDs for a business contract
     * @dev Ordered by creation time (createdAt) ascending, only returns protocols with isActive=true
     * @param contractAddress Business contract address
     * @return Active protocol ID array
     */
    function getActiveProtocolsByOwner(address contractAddress) external view returns (uint256[] memory);

    /**
     * @notice Check if a protocol is active
     * @param protocolId Protocol ID
     * @return Whether active
     */
    function isProtocolActive(uint256 protocolId) external view returns (bool);

    // ============ Admin Functions ============

    /**
     * @notice Set ProtocolSBT contract address
     * @dev Only callable by Admin. Verifies the new SBT contract has granted MINTER_ROLE to this contract.
     * @param sbtAddress ProtocolSBT contract address
     */
    function setProtocolSBT(address sbtAddress) external;

    /**
     * @notice Get ProtocolSBT contract address
     * @return ProtocolSBT contract address
     */
    function getProtocolSBT() external view returns (address);

    /**
     * @notice Pause the contract
     * @dev Only callable by Admin
     */
    function pause() external;

    /**
     * @notice Unpause the contract
     * @dev Only callable by Admin
     */
    function unpause() external;
}
