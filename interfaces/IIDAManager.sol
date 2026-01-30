// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {IProtocolManager} from "./IProtocolManager.sol";

/**
 * @title IIDAManager
 * @notice Interface for IDA lifecycle management
 */
interface IIDAManager {

    // ============ Enums ============

    /// @notice IDA status
    enum IDAStatus {
        PRE,       // Initially created, not transferable
        ACTIVE,    // Official IDA, transferable
        ARCHIVE,   // Archived, transferable
        CLOSED,    // Research project terminated for various reasons, not transferable
        FROZEN     // IDA is frozen, not transferable
    }

    // ============ Events ============

    event IDACreated(uint256 indexed idaTokenId, address indexed creator, address tbaWallet, string metadataURI);
    event ProtocolSigned(uint256 indexed idaTokenId, address indexed tbaWallet, uint256 indexed protocolId, address caller, address idaOwner, uint256 sbtTokenId, string signatureURI);
    event IDAArchived(uint256 indexed idaTokenId, string reason);
    event IDAClosed(uint256 indexed idaTokenId, string reason);
    event IDAFrozen(uint256 indexed idaTokenId, string reason);
    event IDAUnfrozen(uint256 indexed idaTokenId, string reason);
    event AssetUploaded(uint256 indexed idaTokenId, string fileURI);
    event IDATransferred(uint256 indexed idaTokenId, address indexed from, address indexed to);
    event IDAContractUpdated(address indexed oldAddress, address indexed newAddress);
    event ProtocolManagerUpdated(address indexed oldAddress, address indexed newAddress);
    event SignerUpdated(address indexed oldSigner, address indexed newSigner);

    // ============ Errors ============

    /// @notice IDA not found
    error IDANotFound(uint256 idaTokenId);

    /// @notice Caller is not the IDA owner
    error NotIDAOwner(uint256 idaTokenId, address caller);

    /// @notice Invalid IDA status
    error InvalidIDAStatus(uint256 idaTokenId, IDAStatus currentStatus, IDAStatus expectedStatus);

    /// @notice Invalid address
    error InvalidAddress();

    /// @notice Invalid metadata URI
    error InvalidMetadataURI();

    /// @notice Nonce already used
    error NonceAlreadyUsed(uint256 nonce);

    /// @notice Invalid signature
    error InvalidSignature();

    /// @notice Signature expired
    error SignatureExpired(uint256 deadline, uint256 currentTime);

    /// @notice PRE status IDA count exceeded
    error PreIDALimitExceeded(address owner, uint256 currentCount, uint256 maxCount);

    /// @notice Protocol already signed
    error ProtocolAlreadySigned(uint256 idaTokenId, uint256 protocolId);

    /// @notice Not allowed to unfreeze (IDA frozen by FROZEN_ROLE)
    error UnfreezeNotAllowed(uint256 idaTokenId);

    /// @notice IDA is not transferable
    error IDANotTransferable(uint256 idaTokenId);

    /// @notice Only the IDA contract can call this
    error OnlyIDAContract(address caller);

    /// @notice Current status does not allow asset uploads
    error UploadNotAllowed(uint256 idaTokenId, IDAStatus currentStatus);

    // ============ Write Functions ============

    /**
     * @notice Create an IDA
     * @dev Requires a valid EIP-712 signature. Nonce cannot be reused. PRE IDA (unsigned protocol) count cannot exceed 5. Initial status is PRE; IDA NFT is not transferable.
     * @param to Recipient address
     * @param metadataURI Metadata URI
     * @param nonce Off-chain maintained random number
     * @param signature EIP-712 signature (65 bytes)
     * @return idaTokenId IDA Token ID
     * @return wallet TBA wallet address
     */
    function createIDA(
        address to,
        string calldata metadataURI,
        uint256 nonce,
        bytes calldata signature
    ) external returns (uint256 idaTokenId, address wallet);

    /**
     * @notice Sign a protocol and issue an SBT
     * @dev Only the IDA owner can call. Status must be PRE. Each person can only sign once. Status becomes ACTIVE after signing; IDA NFT becomes transferable.
     *      EIP-712 signature data includes idaTokenId, protocolId, name, org, protocolUri, nonce, deadline and other key fields to prevent replay attacks.
     *      Implementation must verify: 1) Signature validity (signer is IDA owner) 2) Nonce not used 3) Deadline not expired 4) Caller is IDA owner 5) protocolUri matches current protocol
     * @param eip712 EIP-712 signature data (includes idaTokenId, protocolId, name, org, protocolUri, nonce, deadline)
     * @param signature EIP-712 signature (signed by IDA owner)
     * @return sbtTokenId Issued SBT tokenId
     */
    function signProtocol(
        IProtocolManager.ProtocolEip712 calldata eip712,
        bytes calldata signature
    ) external returns (uint256 sbtTokenId);

    /**
     * @notice Archive an IDA (ACTIVE => ARCHIVE)
     * @dev Only the IDA owner can call. IDA NFT remains transferable.
     * @param idaTokenId IDA Token ID
     */
    function archiveIDA(uint256 idaTokenId, string calldata reason) external;

    /**
     * @notice Close an IDA (PRE/ACTIVE/ARCHIVE => CLOSED)
     * @dev IDA owner or ADMIN_ROLE can call. IDA NFT becomes non-transferable. FROZEN/CLOSED status cannot be closed.
     * @param idaTokenId IDA Token ID
     * @param reason Reason for closing
     */
    function closeIDA(uint256 idaTokenId, string calldata reason) external;

    /**
     * @notice Freeze an IDA (PRE/ACTIVE/ARCHIVE => FROZEN, not CLOSED status). Records the status at the time of freezing for restoration on unfreeze. If frozen by FROZEN_ROLE, the IDA owner cannot unfreeze on their own.
     * @dev Requires FROZEN_ROLE or IDA owner. IDA NFT becomes non-transferable.
     * @param idaTokenId IDA Token ID
     * @param reason Reason for freezing
     */
    function freezeIDA(uint256 idaTokenId, string calldata reason) external;

    /**
     * @notice Unfreeze an IDA (FROZEN => PRE/ACTIVE/ARCHIVE, not CLOSED status)
     * @dev Requires FROZEN_ROLE or IDA owner. IDA NFT remains non-transferable. If frozen by FROZEN_ROLE, the IDA owner cannot unfreeze on their own.
     * @param idaTokenId IDA Token ID
     * @param reason Reason for unfreezing
     */
    function unfreezeIDA(uint256 idaTokenId, string calldata reason) external;

    /**
     * @notice Upload an asset. Only the IDA owner can upload. This method only records events.
     * @dev Only PRE and ACTIVE statuses allow uploads. ARCHIVE/FROZEN/CLOSED statuses do not allow uploads.
     * @param idaTokenId IDA Token ID
     * @param fileURI File URI
     */
    function uploadAsset(uint256 idaTokenId, string calldata fileURI) external;

    /**
     * @notice Callback on IDA transfer, used to update owner index
     * @dev Only callable by the IDA contract. Called after a successful transfer in IDA._update.
     * @param idaTokenId IDA Token ID
     * @param from Previous owner address
     * @param to New owner address
     */
    function onIDATransferred(uint256 idaTokenId, address from, address to) external;

    // ============ Query Functions ============

    /**
     * @notice Query IDA status
     * @param idaTokenId IDA Token ID
     * @return IDA status
     */
    function getIDAStatus(uint256 idaTokenId) external view returns (IDAStatus);

    /**
     * @notice Query the TBA wallet associated with an IDA
     * @param idaTokenId IDA Token ID
     * @return TBA wallet address
     */
    function getIDAWallet(uint256 idaTokenId) external view returns (address);

    /**
     * @notice Query the number of unsigned-protocol IDAs for an address
     * @param owner Address
     * @return Number of unsigned-protocol IDAs
     */
    function getPreCount(address owner) external view returns (uint256);

    /**
     * @notice Paginated query of all IDAs owned by an address
     * @dev Ordered by tokenId ascending. Offset is based on the sorted list position.
     *      Note: If new IDAs are created or transferred during pagination, data duplication or omission may occur.
     *      It is recommended that the frontend uses `total` to verify data integrity during critical operations.
     * @param owner Address
     * @param offset Offset (starting from 0)
     * @param limit Limit count (recommended not to exceed 100)
     * @return idaTokenIds IDA Token ID array (ordered by tokenId ascending)
     * @return total Total number of IDAs owned by the address
     */
    function getIDAsByOwner(address owner, uint256 offset, uint256 limit) external view returns (uint256[] memory idaTokenIds, uint256 total);

    /**
     * @notice Query whether a nonce has been used
     * @param nonce Nonce value
     * @return Whether used
     */
    function isNonceUsed(uint256 nonce) external view returns (bool);

    // ============ Protocol Signing Queries ============

    /**
     * @notice Check if an IDA has completed all required protocol signings for this contract
     * @param idaTokenId IDA Token ID
     * @return Whether all protocol signings are completed
     */
    function hasCompletedProtocols(uint256 idaTokenId) external view returns (bool);

    /**
     * @notice Get the list of signed protocol IDs for an IDA (related to this contract)
     * @dev Ordered by signing time ascending
     * @param idaTokenId IDA Token ID
     * @return Signed protocol ID array
     */
    function getSignedProtocols(uint256 idaTokenId) external view returns (uint256[] memory);

    /**
     * @notice Get the list of unsigned protocol IDs for an IDA (related to this contract)
     * @dev Ordered by protocolId ascending, only returns active protocols
     * @param idaTokenId IDA Token ID
     * @return Unsigned protocol ID array
     */
    function getUnsignedProtocols(uint256 idaTokenId) external view returns (uint256[] memory);

    /**
     * @notice Get all required protocol IDs for this contract
     * @dev Ordered by protocolId ascending, only returns active protocols
     * @return Protocol ID array
     */
    function getRequiredProtocols() external view returns (uint256[] memory);

    /**
     * @notice Check if an IDA is transferable
     * @param idaTokenId IDA Token ID
     * @return Whether transferable
     */
    function isTransferable(uint256 idaTokenId) external view returns (bool);

    // ============ Admin Functions ============

    /**
     * @notice Set the EIP-712 signer address
     * @dev Requires ADMIN_ROLE
     * @param newSigner New signer address
     */
    function setSigner(address newSigner) external;

    /**
     * @notice Pause the contract
     * @dev Requires ADMIN_ROLE
     */
    function pause() external;

    /**
     * @notice Unpause the contract
     * @dev Requires ADMIN_ROLE
     */
    function unpause() external;
}
