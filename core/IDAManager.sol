// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {ReentrancyGuardUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/ReentrancyGuardUpgradeable.sol";
import {EIP712Upgradeable} from "@openzeppelin/contracts-upgradeable/utils/cryptography/EIP712Upgradeable.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {IIDAManager} from "../interfaces/IIDAManager.sol";
import {IProtocolManager} from "../interfaces/IProtocolManager.sol";
import {IIDA} from "../interfaces/IIDA.sol";

/**
 * @title IDAManager
 * @notice IDA lifecycle management contract
 * @dev Implements IIDAManager interface, uses UUPS upgradeable pattern and EIP-712 signature verification
 */
contract IDAManager is
    Initializable,
    AccessControlUpgradeable,
    PausableUpgradeable,
    ReentrancyGuardUpgradeable,
    EIP712Upgradeable,
    UUPSUpgradeable,
    IIDAManager
{
    using ECDSA for bytes32;

    bytes32 public constant ADMIN_ROLE = keccak256("ADMIN_ROLE");
    bytes32 public constant FROZEN_ROLE = keccak256("FROZEN_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    // EIP-712 type hashes
    bytes32 private constant CREATE_IDA_TYPEHASH =
        keccak256("CreateIDA(address to,string metadataURI,uint256 nonce)");

    bytes32 private constant SIGN_PROTOCOL_TYPEHASH =
        keccak256("SignProtocol(uint256 idaTokenId,uint256 protocolId,string protocolUri,uint256 nonce,uint256 deadline)");

    // PRE IDA count limit
    uint256 public constant MAX_PRE_IDA_COUNT = 5;

    /// @notice IDA extended information
    struct IDAInfo {
        IDAStatus status;           // Current status
        IDAStatus previousStatus;   // Status before freezing (used for restoring on unfreeze)
        bool frozenByRole;          // Whether frozen by FROZEN_ROLE
    }

    /// @custom:storage-location erc7201:opensci.storage.IDAManager
    struct IDAManagerStorage {
        // IDA contract address
        address idaContract;
        // ProtocolManager contract address
        address protocolManager;
        // EIP-712 signer address
        address signer;
        // nonce => used
        mapping(uint256 => bool) usedNonces;
        // idaTokenId => IDAInfo
        mapping(uint256 => IDAInfo) idaInfos;
        // owner => number of IDAs in PRE status
        mapping(address => uint256) preCount;
        // owner => idaTokenIds[]
        mapping(address => uint256[]) ownerIDAs;
        // idaTokenId => index in ownerIDAs
        mapping(uint256 => uint256) idaIndex;
        // List of required protocol IDs for this contract
        uint256[] requiredProtocols;
    }

    // keccak256(abi.encode(uint256(keccak256("opensci.storage.IDAManager")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant IDAManagerStorageLocation =
        0x5f3d8c5b2a1e9f7c4d6b8a0e3c5f7d9b1a3c5e7f9d1b3a5c7e9f1d3b5a7c9e00;

    function _getIDAManagerStorage() private pure returns (IDAManagerStorage storage $) {
        assembly {
            $.slot := IDAManagerStorageLocation
        }
    }

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /**
     * @notice Initialize the contract
     * @param admin Admin address
     * @param _idaContract IDA contract address
     * @param _protocolManager ProtocolManager contract address
     * @param _signer EIP-712 signer address
     */
    function initialize(
        address admin,
        address _idaContract,
        address _protocolManager,
        address _signer
    ) public initializer {
        __AccessControl_init();
        __Pausable_init();
        __ReentrancyGuard_init();
        __EIP712_init("IDAManager", "1");
        __UUPSUpgradeable_init();

        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(ADMIN_ROLE, admin);
        _grantRole(FROZEN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);

        IDAManagerStorage storage $ = _getIDAManagerStorage();
        $.idaContract = _idaContract;
        $.protocolManager = _protocolManager;
        $.signer = _signer;
    }

    // ============ Write Functions ============

    /// @inheritdoc IIDAManager
    function createIDA(
        address to,
        string calldata metadataURI,
        uint256 nonce,
        bytes calldata signature
    ) external whenNotPaused nonReentrant returns (uint256 idaTokenId, address wallet) {
        if (to == address(0)) revert InvalidAddress();
        if (bytes(metadataURI).length == 0) revert InvalidMetadataURI();

        IDAManagerStorage storage $ = _getIDAManagerStorage();

        // Verify nonce
        if ($.usedNonces[nonce]) revert NonceAlreadyUsed(nonce);

        // Verify signature
        bytes32 structHash = keccak256(abi.encode(
            CREATE_IDA_TYPEHASH,
            to,
            keccak256(bytes(metadataURI)),
            nonce
        ));
        bytes32 hash = _hashTypedDataV4(structHash);
        address recoveredSigner = hash.recover(signature);
        if (recoveredSigner != $.signer) revert InvalidSignature();

        // Check PRE IDA count limit
        if ($.preCount[to] >= MAX_PRE_IDA_COUNT) {
            revert PreIDALimitExceeded(to, $.preCount[to], MAX_PRE_IDA_COUNT);
        }

        // Mark nonce as used
        $.usedNonces[nonce] = true;

        // Call IDA contract to create IDA
        (idaTokenId, wallet) = IIDA($.idaContract).createIDA(to, metadataURI);

        // Initialize IDA status
        $.idaInfos[idaTokenId] = IDAInfo({
            status: IDAStatus.PRE,
            previousStatus: IDAStatus.PRE,
            frozenByRole: false
        });

        // Update PRE count
        $.preCount[to]++;

        // Record owner's IDA
        $.idaIndex[idaTokenId] = $.ownerIDAs[to].length;
        $.ownerIDAs[to].push(idaTokenId);

        emit IDACreated(idaTokenId, to, wallet, metadataURI);

        return (idaTokenId, wallet);
    }

    /// @inheritdoc IIDAManager
    function signProtocol(
        IProtocolManager.ProtocolEip712 calldata eip712,
        bytes calldata signature
    ) external whenNotPaused nonReentrant returns (uint256 sbtTokenId) {
        IDAManagerStorage storage $ = _getIDAManagerStorage();

        // Validate basic conditions
        _validateSignProtocolBasic($, eip712);

        // Validate EIP-712 signature
        _validateSignProtocolSignature($, eip712, signature);

        // Mark nonce as used
        $.usedNonces[eip712.nonce] = true;

        // Get tbaWallet from IDA contract
        address tbaWallet = IIDA($.idaContract).getWallet(eip712.idaTokenId);

        // Call ProtocolManager to sign protocol
        sbtTokenId = IProtocolManager($.protocolManager).signProtocol(
            eip712.idaTokenId,
            tbaWallet,
            eip712.protocolId,
            eip712.protocolUri
        );

        // Update status
        _updateStatusAfterSign($, eip712.idaTokenId);

        // Get idaOwner for event logging
        address idaOwner = IERC721($.idaContract).ownerOf(eip712.idaTokenId);
        emit ProtocolSigned(eip712.idaTokenId, tbaWallet, eip712.protocolId, msg.sender, idaOwner, sbtTokenId, eip712.protocolUri);

        return sbtTokenId;
    }

    /**
     * @notice Validate basic conditions for protocol signing
     */
    function _validateSignProtocolBasic(
        IDAManagerStorage storage $,
        IProtocolManager.ProtocolEip712 calldata eip712
    ) internal view {
        // Verify caller is the IDA owner
        address idaOwner = IERC721($.idaContract).ownerOf(eip712.idaTokenId);
        if (msg.sender != idaOwner) {
            revert NotIDAOwner(eip712.idaTokenId, msg.sender);
        }

        // Verify IDA status must be PRE or ACTIVE
        IDAStatus status = $.idaInfos[eip712.idaTokenId].status;
        if (status != IDAStatus.PRE && status != IDAStatus.ACTIVE) {
            revert InvalidIDAStatus(eip712.idaTokenId, status, IDAStatus.PRE);
        }

        // Verify deadline
        if (block.timestamp > eip712.deadline) {
            revert SignatureExpired(eip712.deadline, block.timestamp);
        }

        // Verify nonce
        if ($.usedNonces[eip712.nonce]) revert NonceAlreadyUsed(eip712.nonce);

        // Verify protocol URI match
//        IProtocolManager.Protocol memory protocol = IProtocolManager($.protocolManager).getProtocol(eip712.protocolId);
//        if (keccak256(bytes(protocol.uri)) != keccak256(bytes(eip712.protocolUri))) {
//            revert IProtocolManager.ProtocolUriMismatch(eip712.protocolId, protocol.uri, eip712.protocolUri);
//        }
    }

    /**
     * @notice Validate EIP-712 signature
     */
    function _validateSignProtocolSignature(
        IDAManagerStorage storage $,
        IProtocolManager.ProtocolEip712 calldata eip712,
        bytes calldata signature
    ) internal view {
        bytes32 structHash = keccak256(abi.encode(
            SIGN_PROTOCOL_TYPEHASH,
            eip712.idaTokenId,
            eip712.protocolId,
            keccak256(bytes(eip712.protocolUri)),
            eip712.nonce,
            eip712.deadline
        ));

        address recoveredSigner = _hashTypedDataV4(structHash).recover(signature);
        // Verify signer is the IDA owner
        address idaOwner = IERC721($.idaContract).ownerOf(eip712.idaTokenId);
        if (recoveredSigner != idaOwner) revert InvalidSignature();
    }

    /**
     * @notice Update status after signing
     */
    function _updateStatusAfterSign(IDAManagerStorage storage $, uint256 idaTokenId) internal {
        // Check if all required protocols have been signed
        if (_hasCompletedAllRequiredProtocols(idaTokenId)) {
            if ( $.idaInfos[idaTokenId].status == IDAStatus.PRE) {
                // Update status to ACTIVE
                $.idaInfos[idaTokenId].status = IDAStatus.ACTIVE;
                // Decrease PRE count
                address idaOwner = IERC721($.idaContract).ownerOf(idaTokenId);
                $.preCount[idaOwner]--;
            }
        }
    }

    /// @inheritdoc IIDAManager
    function archiveIDA(uint256 idaTokenId, string calldata reason) external whenNotPaused {
        IDAManagerStorage storage $ = _getIDAManagerStorage();

        // Verify caller is the IDA owner
        address idaOwner = IERC721($.idaContract).ownerOf(idaTokenId);
        if (msg.sender != idaOwner) {
            revert NotIDAOwner(idaTokenId, msg.sender);
        }

        IDAInfo storage info = $.idaInfos[idaTokenId];
        if (info.status != IDAStatus.ACTIVE) {
            revert InvalidIDAStatus(idaTokenId, info.status, IDAStatus.ACTIVE);
        }

        info.status = IDAStatus.ARCHIVE;

        emit IDAArchived(idaTokenId, reason);
    }

    /// @inheritdoc IIDAManager
    function closeIDA(uint256 idaTokenId, string calldata reason) external whenNotPaused {
        IDAManagerStorage storage $ = _getIDAManagerStorage();

        // IDA owner or ADMIN_ROLE can call
        address idaOwner = IERC721($.idaContract).ownerOf(idaTokenId);
        if (msg.sender != idaOwner && !hasRole(ADMIN_ROLE, msg.sender)) {
            revert NotIDAOwner(idaTokenId, msg.sender);
        }

        IDAInfo storage info = $.idaInfos[idaTokenId];

        // PRE/ACTIVE/ARCHIVE status can be closed; FROZEN/CLOSED cannot
        if (info.status == IDAStatus.FROZEN || info.status == IDAStatus.CLOSED) {
            revert InvalidIDAStatus(idaTokenId, info.status, IDAStatus.ACTIVE);
        }

        // If closing from PRE status, decrease PRE count
        if (info.status == IDAStatus.PRE) {
            $.preCount[idaOwner]--;
        }

        info.status = IDAStatus.CLOSED;

        emit IDAClosed(idaTokenId, reason);
    }

    /// @inheritdoc IIDAManager
    function freezeIDA(uint256 idaTokenId, string calldata reason) external whenNotPaused {
        IDAManagerStorage storage $ = _getIDAManagerStorage();

        address idaOwner = IERC721($.idaContract).ownerOf(idaTokenId);
        bool isFrozenRole = hasRole(FROZEN_ROLE, msg.sender);
        bool isOwner = msg.sender == idaOwner;

        if (!isFrozenRole && !isOwner) {
            revert NotIDAOwner(idaTokenId, msg.sender);
        }

        IDAInfo storage info = $.idaInfos[idaTokenId];

        // Cannot freeze already closed or frozen IDAs
        if (info.status == IDAStatus.CLOSED || info.status == IDAStatus.FROZEN) {
            revert InvalidIDAStatus(idaTokenId, info.status, IDAStatus.ACTIVE);
        }

        // Record status before freezing
        info.previousStatus = info.status;
        info.status = IDAStatus.FROZEN;
        info.frozenByRole = isFrozenRole;

        // If freezing from PRE status, decrease PRE count
        if (info.previousStatus == IDAStatus.PRE) {
            $.preCount[idaOwner]--;
        }

        emit IDAFrozen(idaTokenId, reason);
    }

    /// @inheritdoc IIDAManager
    function unfreezeIDA(uint256 idaTokenId, string calldata reason) external whenNotPaused {
        IDAManagerStorage storage $ = _getIDAManagerStorage();

        address idaOwner = IERC721($.idaContract).ownerOf(idaTokenId);
        bool isFrozenRole = hasRole(FROZEN_ROLE, msg.sender);
        bool isOwner = msg.sender == idaOwner;

        if (!isFrozenRole && !isOwner) {
            revert NotIDAOwner(idaTokenId, msg.sender);
        }

        IDAInfo storage info = $.idaInfos[idaTokenId];

        if (info.status != IDAStatus.FROZEN) {
            revert InvalidIDAStatus(idaTokenId, info.status, IDAStatus.FROZEN);
        }

        // If frozen by FROZEN_ROLE, only FROZEN_ROLE can unfreeze
        if (info.frozenByRole && !isFrozenRole) {
            revert UnfreezeNotAllowed(idaTokenId);
        }

        // Restore status before freezing
        info.status = info.previousStatus;
        info.frozenByRole = false;

        // If restoring to PRE status, increase PRE count
        if (info.status == IDAStatus.PRE) {
            $.preCount[idaOwner]++;
        }

        emit IDAUnfrozen(idaTokenId, reason);
    }

    /// @inheritdoc IIDAManager
    function uploadAsset(uint256 idaTokenId, string calldata fileURI) external whenNotPaused {
        IDAManagerStorage storage $ = _getIDAManagerStorage();

        // Verify caller is the IDA owner
        address idaOwner = IERC721($.idaContract).ownerOf(idaTokenId);
        if (msg.sender != idaOwner) {
            revert NotIDAOwner(idaTokenId, msg.sender);
        }

        // Only PRE and ACTIVE statuses allow asset uploads
        IDAStatus status = $.idaInfos[idaTokenId].status;
        if (status != IDAStatus.PRE && status != IDAStatus.ACTIVE) {
            revert UploadNotAllowed(idaTokenId, status);
        }

        emit AssetUploaded(idaTokenId, fileURI);
    }

    /// @inheritdoc IIDAManager
    function onIDATransferred(uint256 idaTokenId, address from, address to) external {
        IDAManagerStorage storage $ = _getIDAManagerStorage();

        // Only the IDA contract can call this
        if (msg.sender != $.idaContract) {
            revert OnlyIDAContract(msg.sender);
        }

        // Remove from previous owner's list
        _removeFromOwnerList($, from, idaTokenId);

        // Add to new owner's list
        $.idaIndex[idaTokenId] = $.ownerIDAs[to].length;
        $.ownerIDAs[to].push(idaTokenId);

        emit IDATransferred(idaTokenId, from, to);
    }

    /**
     * @notice Remove an IDA from the owner's list
     * @dev Uses swap-and-pop for efficient removal
     */
    function _removeFromOwnerList(
        IDAManagerStorage storage $,
        address owner,
        uint256 idaTokenId
    ) internal {
        uint256[] storage ownerList = $.ownerIDAs[owner];
        uint256 index = $.idaIndex[idaTokenId];

        // If not the last element, move the last element to the current position
        uint256 lastIndex = ownerList.length - 1;
        if (index != lastIndex) {
            uint256 lastTokenId = ownerList[lastIndex];
            ownerList[index] = lastTokenId;
            $.idaIndex[lastTokenId] = index;
        }

        // Delete the last element
        ownerList.pop();
        delete $.idaIndex[idaTokenId];
    }

    // ============ Query Functions ============

    /// @inheritdoc IIDAManager
    function getIDAStatus(uint256 idaTokenId) external view returns (IDAStatus) {
        IDAManagerStorage storage $ = _getIDAManagerStorage();
        return $.idaInfos[idaTokenId].status;
    }

    /// @inheritdoc IIDAManager
    function getIDAWallet(uint256 idaTokenId) external view returns (address) {
        IDAManagerStorage storage $ = _getIDAManagerStorage();
        return IIDA($.idaContract).getWallet(idaTokenId);
    }

    /// @inheritdoc IIDAManager
    function getPreCount(address owner) external view returns (uint256) {
        IDAManagerStorage storage $ = _getIDAManagerStorage();
        return $.preCount[owner];
    }

    /// @inheritdoc IIDAManager
    function getIDAsByOwner(
        address owner,
        uint256 offset,
        uint256 limit
    ) external view returns (uint256[] memory idaTokenIds, uint256 total) {
        IDAManagerStorage storage $ = _getIDAManagerStorage();
        uint256[] storage allIDAs = $.ownerIDAs[owner];
        total = allIDAs.length;

        if (offset >= total) {
            return (new uint256[](0), total);
        }

        uint256 end = offset + limit;
        if (end > total) {
            end = total;
        }

        uint256 resultLength = end - offset;
        idaTokenIds = new uint256[](resultLength);

        for (uint256 i = 0; i < resultLength; i++) {
            idaTokenIds[i] = allIDAs[offset + i];
        }

        return (idaTokenIds, total);
    }

    /// @inheritdoc IIDAManager
    function isNonceUsed(uint256 nonce) external view returns (bool) {
        IDAManagerStorage storage $ = _getIDAManagerStorage();
        return $.usedNonces[nonce];
    }

    // ============ Protocol Signing Queries ============

    /// @inheritdoc IIDAManager
    function hasCompletedProtocols(uint256 idaTokenId) external view returns (bool) {
        return _hasCompletedAllRequiredProtocols(idaTokenId);
    }

    /// @inheritdoc IIDAManager
    function getSignedProtocols(uint256 idaTokenId) external view returns (uint256[] memory) {
        IDAManagerStorage storage $ = _getIDAManagerStorage();
        IProtocolManager pm = IProtocolManager($.protocolManager);

        uint256[] memory required = $.requiredProtocols;
        uint256 count = 0;

        // Count the number of signed protocols
        for (uint256 i = 0; i < required.length; i++) {
            if (pm.hasSignedProtocolByIDA(idaTokenId, required[i])) {
                count++;
            }
        }

        // Create result array
        uint256[] memory result = new uint256[](count);
        uint256 index = 0;
        for (uint256 i = 0; i < required.length; i++) {
            if (pm.hasSignedProtocolByIDA(idaTokenId, required[i])) {
                result[index++] = required[i];
            }
        }

        return result;
    }

    /// @inheritdoc IIDAManager
    function getUnsignedProtocols(uint256 idaTokenId) external view returns (uint256[] memory) {
        IDAManagerStorage storage $ = _getIDAManagerStorage();
        IProtocolManager pm = IProtocolManager($.protocolManager);

        uint256[] memory required = $.requiredProtocols;
        uint256 count = 0;

        // Count the number of unsigned protocols
        for (uint256 i = 0; i < required.length; i++) {
            if (pm.isProtocolActive(required[i]) && !pm.hasSignedProtocolByIDA(idaTokenId, required[i])) {
                count++;
            }
        }

        // Create result array
        uint256[] memory result = new uint256[](count);
        uint256 index = 0;
        for (uint256 i = 0; i < required.length; i++) {
            if (pm.isProtocolActive(required[i]) && !pm.hasSignedProtocolByIDA(idaTokenId, required[i])) {
                result[index++] = required[i];
            }
        }

        return result;
    }

    /// @inheritdoc IIDAManager
    function getRequiredProtocols() external view returns (uint256[] memory) {
        IDAManagerStorage storage $ = _getIDAManagerStorage();
        IProtocolManager pm = IProtocolManager($.protocolManager);

        uint256[] memory required = $.requiredProtocols;
        uint256 count = 0;

        // Count active protocols
        for (uint256 i = 0; i < required.length; i++) {
            if (pm.isProtocolActive(required[i])) {
                count++;
            }
        }

        // Create result array
        uint256[] memory result = new uint256[](count);
        uint256 index = 0;
        for (uint256 i = 0; i < required.length; i++) {
            if (pm.isProtocolActive(required[i])) {
                result[index++] = required[i];
            }
        }

        return result;
    }

    /// @inheritdoc IIDAManager
    function isTransferable(uint256 idaTokenId) external view returns (bool) {
        IDAManagerStorage storage $ = _getIDAManagerStorage();
        IDAStatus status = $.idaInfos[idaTokenId].status;
        // ACTIVE and ARCHIVE statuses are transferable
        return status == IDAStatus.ACTIVE || status == IDAStatus.ARCHIVE;
    }

    // ============ Admin Functions ============

    /// @inheritdoc IIDAManager
    function setSigner(address newSigner) external onlyRole(ADMIN_ROLE) {
        if (newSigner == address(0)) revert InvalidAddress();
        IDAManagerStorage storage $ = _getIDAManagerStorage();
        address oldSigner = $.signer;
        $.signer = newSigner;

        emit SignerUpdated(oldSigner, newSigner);
    }

    /// @inheritdoc IIDAManager
    function pause() external onlyRole(ADMIN_ROLE) {
        _pause();
    }

    /// @inheritdoc IIDAManager
    function unpause() external onlyRole(ADMIN_ROLE) {
        _unpause();
    }

    /**
     * @notice Set IDA contract address
     * @dev Only callable by ADMIN_ROLE
     * @param _idaContract IDA contract address
     */
    function setIDAContract(address _idaContract) external onlyRole(ADMIN_ROLE) {
        if (_idaContract == address(0)) revert InvalidAddress();
        IDAManagerStorage storage $ = _getIDAManagerStorage();
        address oldAddress = $.idaContract;
        $.idaContract = _idaContract;

        emit IDAContractUpdated(oldAddress, _idaContract);
    }

    /**
     * @notice Set ProtocolManager contract address
     * @dev Only callable by ADMIN_ROLE
     * @param _protocolManager ProtocolManager contract address
     */
    function setProtocolManager(address _protocolManager) external onlyRole(ADMIN_ROLE) {
        if (_protocolManager == address(0)) revert InvalidAddress();
        IDAManagerStorage storage $ = _getIDAManagerStorage();
        address oldAddress = $.protocolManager;
        $.protocolManager = _protocolManager;

        emit ProtocolManagerUpdated(oldAddress, _protocolManager);
    }

    /**
     * @notice Add a required protocol
     * @dev Only callable by ADMIN_ROLE
     * @param protocolId Protocol ID
     */
    function addRequiredProtocol(uint256 protocolId) external onlyRole(ADMIN_ROLE) {
        IDAManagerStorage storage $ = _getIDAManagerStorage();
        $.requiredProtocols.push(protocolId);
    }

    /**
     * @notice Remove a required protocol
     * @dev Only callable by ADMIN_ROLE
     * @param protocolId Protocol ID
     */
    function removeRequiredProtocol(uint256 protocolId) external onlyRole(ADMIN_ROLE) {
        IDAManagerStorage storage $ = _getIDAManagerStorage();
        uint256[] storage required = $.requiredProtocols;
        IProtocolManager pm = IProtocolManager($.protocolManager);
        for (uint256 i = 0; i < required.length; i++) {
            if (required[i] == protocolId) {
                // Move the last element to the current position, then delete the last one
                required[i] = required[required.length - 1];
                required.pop();
                pm.deactivateProtocol(protocolId);
                break;
            }
        }
    }

    /**
     * @notice Get IDA contract address
     * @return IDA contract address
     */
    function getIDAContract() external view returns (address) {
        IDAManagerStorage storage $ = _getIDAManagerStorage();
        return $.idaContract;
    }

    /**
     * @notice Get ProtocolManager contract address
     * @return ProtocolManager contract address
     */
    function getProtocolManager() external view returns (address) {
        IDAManagerStorage storage $ = _getIDAManagerStorage();
        return $.protocolManager;
    }

    /**
     * @notice Get signer address
     * @return Signer address
     */
    function getSigner() external view returns (address) {
        IDAManagerStorage storage $ = _getIDAManagerStorage();
        return $.signer;
    }

    // ============ Internal Functions ============

    /**
     * @notice Check if IDA has completed all required protocol signings
     */
    function _hasCompletedAllRequiredProtocols(uint256 idaTokenId) internal view returns (bool) {
        IDAManagerStorage storage $ = _getIDAManagerStorage();
        IProtocolManager pm = IProtocolManager($.protocolManager);

        uint256[] memory required = $.requiredProtocols;

        for (uint256 i = 0; i < required.length; i++) {
            // Only check active protocols
            if (pm.isProtocolActive(required[i])) {
                if (!pm.hasSignedProtocolByIDA(idaTokenId, required[i])) {
                    return false;
                }
            }
        }

        return true;
    }

    /**
     * @notice Required override for UUPS pattern
     */
    function _authorizeUpgrade(address newImplementation) internal override onlyRole(UPGRADER_ROLE) {}

    /**
     * @notice Required override for multiple inheritance
     */
    function supportsInterface(bytes4 interfaceId)
        public
        view
        override(AccessControlUpgradeable)
        returns (bool)
    {
        return super.supportsInterface(interfaceId);
    }
}
