// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {ReentrancyGuardUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/ReentrancyGuardUpgradeable.sol";
import {IProtocolManager} from "../interfaces/IProtocolManager.sol";

interface IProtocolSBT {
    function mint(address to, uint256 tokenId) external;
    function MINTER_ROLE() external view returns (bytes32);
    function hasRole(bytes32 role, address account) external view returns (bool);
}

/**
 * @title ProtocolManager
 * @notice Protocol management contract - manages protocol registration, updates, deactivation, and signing
 * @dev Implements IProtocolManager interface, uses UUPS upgradeable pattern
 */
contract ProtocolManager is
    Initializable,
    AccessControlUpgradeable,
    PausableUpgradeable,
    ReentrancyGuardUpgradeable,
    UUPSUpgradeable,
    IProtocolManager
{
    bytes32 public constant ADMIN_ROLE = keccak256("ADMIN_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// @custom:storage-location erc7201:opensci.storage.ProtocolManager
    struct ProtocolManagerStorage {
        // ProtocolSBT contract address
        address protocolSBT;
        // @deprecated Unused, retained for storage layout compatibility
        uint256 __deprecated_nextSbtTokenId;
        // protocolId => Protocol
        mapping(uint256 => Protocol) protocols;
        // protocolId => exists
        mapping(uint256 => bool) protocolExists;
        // owner => protocolIds[]
        mapping(address => uint256[]) ownerProtocols;
        // idaTokenId => protocolId => SignRecord
        mapping(uint256 => mapping(uint256 => SignRecord)) idaSignRecords;
        // idaTokenId => signedProtocolIds[]
        mapping(uint256 => uint256[]) idaSignedProtocols;
        // tbaWallet => protocolId => signed
        mapping(address => mapping(uint256 => bool)) tbaSignedProtocols;
        // tbaWallet => SignRecord[]
        mapping(address => SignRecord[]) tbaSignRecords;
    }

    // keccak256(abi.encode(uint256(keccak256("opensci.storage.ProtocolManager")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant ProtocolManagerStorageLocation =
        0x9f2df0fed2c77648de5860a4cc508cd0818c85b8b8a1ab4ceeef8d981c8f0600;

    function _getProtocolManagerStorage() private pure returns (ProtocolManagerStorage storage $) {
        assembly {
            $.slot := ProtocolManagerStorageLocation
        }
    }

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /**
     * @notice Initialize the contract
     * @param admin Admin address
     * @param _protocolSBT ProtocolSBT contract address
     */
    function initialize(address admin, address _protocolSBT) public initializer {
        __AccessControl_init();
        __Pausable_init();
        __ReentrancyGuard_init();
        __UUPSUpgradeable_init();

        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);

        ProtocolManagerStorage storage $ = _getProtocolManagerStorage();
        $.protocolSBT = _protocolSBT;
    }

    // ============ Protocol Management ============

    /// @inheritdoc IProtocolManager
    function registerProtocol(
        uint256 protocolId,
        address businessContract,
        string calldata uri
    ) external whenNotPaused onlyRole(ADMIN_ROLE) {
        if (businessContract == address(0)) revert InvalidAddress();
        if (bytes(uri).length == 0) revert InvalidURI();

        ProtocolManagerStorage storage $ = _getProtocolManagerStorage();

        if ($.protocolExists[protocolId]) {
            revert ProtocolAlreadyExists(protocolId);
        }

        $.protocols[protocolId] = Protocol({
            owner: businessContract,
            uri: uri,
            createdAt: block.timestamp,
            updatedAt: block.timestamp,
            version: 1,
            isActive: true
        });

        $.protocolExists[protocolId] = true;
        $.ownerProtocols[businessContract].push(protocolId);

        emit ProtocolRegistered(protocolId, businessContract, uri);
    }

    /// @inheritdoc IProtocolManager
    function updateProtocol(uint256 protocolId, string calldata newUri) external whenNotPaused {
        if (bytes(newUri).length == 0) revert InvalidURI();

        ProtocolManagerStorage storage $ = _getProtocolManagerStorage();

        if (!$.protocolExists[protocolId]) {
            revert ProtocolNotFound(protocolId);
        }

        Protocol storage protocol = $.protocols[protocolId];

        if (protocol.owner != msg.sender) {
            revert NotProtocolOwner(protocolId, msg.sender);
        }

        protocol.uri = newUri;
        protocol.updatedAt = block.timestamp;
        protocol.version += 1;

        emit ProtocolUpdated(protocolId, newUri, protocol.version);
    }

    /// @inheritdoc IProtocolManager
    function deactivateProtocol(uint256 protocolId) external whenNotPaused {
        ProtocolManagerStorage storage $ = _getProtocolManagerStorage();

        if (!$.protocolExists[protocolId]) {
            revert ProtocolNotFound(protocolId);
        }

        Protocol storage protocol = $.protocols[protocolId];

        if (protocol.owner != msg.sender) {
            revert NotProtocolOwner(protocolId, msg.sender);
        }

        if (!protocol.isActive) {
            revert ProtocolNotActive(protocolId);
        }

        protocol.isActive = false;
        protocol.updatedAt = block.timestamp;

        emit ProtocolDeactivated(protocolId);
    }

    /// @inheritdoc IProtocolManager
    function activateProtocol(uint256 protocolId) external whenNotPaused {
        ProtocolManagerStorage storage $ = _getProtocolManagerStorage();

        if (!$.protocolExists[protocolId]) {
            revert ProtocolNotFound(protocolId);
        }

        Protocol storage protocol = $.protocols[protocolId];

        if (protocol.owner != msg.sender) {
            revert NotProtocolOwner(protocolId, msg.sender);
        }

        if (protocol.isActive) {
            revert ProtocolAlreadyActive(protocolId);
        }

        protocol.isActive = true;
        protocol.updatedAt = block.timestamp;

        emit ProtocolActivated(protocolId);
    }

    // ============ Protocol Signing ============

    /// @inheritdoc IProtocolManager
    function signProtocol(
        uint256 idaTokenId,
        address tbaWallet,
        uint256 protocolId,
        string calldata signatureURI
    ) external whenNotPaused nonReentrant returns (uint256 sbtTokenId) {
        if (tbaWallet == address(0)) revert InvalidAddress();
        if (bytes(signatureURI).length == 0) revert InvalidURI();

        ProtocolManagerStorage storage $ = _getProtocolManagerStorage();

        if (!$.protocolExists[protocolId]) {
            revert ProtocolNotFound(protocolId);
        }

        Protocol storage protocol = $.protocols[protocolId];

        // Only the owning business contract can call this
        if (protocol.owner != msg.sender) {
            revert NotProtocolOwner(protocolId, msg.sender);
        }

        if (!protocol.isActive) {
            revert ProtocolNotActive(protocolId);
        }

        // Check if already signed
        if ($.idaSignRecords[idaTokenId][protocolId].signedAt != 0) {
            revert AlreadySigned(idaTokenId, protocolId);
        }

        // Mint SBT
        sbtTokenId = protocolId;
        if ($.protocolSBT != address(0)) {
            IProtocolSBT($.protocolSBT).mint(tbaWallet, sbtTokenId);
        }

        // Create sign record
        SignRecord memory record = SignRecord({
            idaTokenId: idaTokenId,
            tbaWallet: tbaWallet,
            protocolId: protocolId,
            sbtTokenId: sbtTokenId,
            signedAt: block.timestamp,
            signatureURI: signatureURI
        });

        // Store record
        $.idaSignRecords[idaTokenId][protocolId] = record;
        $.idaSignedProtocols[idaTokenId].push(protocolId);
        $.tbaSignedProtocols[tbaWallet][protocolId] = true;
        $.tbaSignRecords[tbaWallet].push(record);

        emit ProtocolSigned(idaTokenId, tbaWallet, protocolId, sbtTokenId, signatureURI);

        return sbtTokenId;
    }

    // ============ Query by idaTokenId ============

    /// @inheritdoc IProtocolManager
    function getSignRecordsByIDA(uint256 idaTokenId) external view returns (SignRecord[] memory) {
        ProtocolManagerStorage storage $ = _getProtocolManagerStorage();
        uint256[] storage signedProtocols = $.idaSignedProtocols[idaTokenId];
        uint256 length = signedProtocols.length;

        SignRecord[] memory records = new SignRecord[](length);
        for (uint256 i = 0; i < length; i++) {
            records[i] = $.idaSignRecords[idaTokenId][signedProtocols[i]];
        }

        return records;
    }

    /// @inheritdoc IProtocolManager
    function getSignedProtocolsByIDA(uint256 idaTokenId) external view returns (uint256[] memory) {
        ProtocolManagerStorage storage $ = _getProtocolManagerStorage();
        return $.idaSignedProtocols[idaTokenId];
    }

    /// @inheritdoc IProtocolManager
    function hasSignedProtocolByIDA(uint256 idaTokenId, uint256 protocolId) external view returns (bool) {
        ProtocolManagerStorage storage $ = _getProtocolManagerStorage();
        return $.idaSignRecords[idaTokenId][protocolId].signedAt != 0;
    }

    /// @inheritdoc IProtocolManager
    function getSignRecordByIDA(uint256 idaTokenId, uint256 protocolId) external view returns (SignRecord memory) {
        ProtocolManagerStorage storage $ = _getProtocolManagerStorage();
        return $.idaSignRecords[idaTokenId][protocolId];
    }

    /// @inheritdoc IProtocolManager
    function hasCompletedAllProtocolsByIDA(uint256 idaTokenId, address contractAddress) external view returns (bool) {
        ProtocolManagerStorage storage $ = _getProtocolManagerStorage();
        uint256[] storage ownerProtos = $.ownerProtocols[contractAddress];

        for (uint256 i = 0; i < ownerProtos.length; i++) {
            uint256 protocolId = ownerProtos[i];
            // Only check active protocols
            if ($.protocols[protocolId].isActive) {
                if ($.idaSignRecords[idaTokenId][protocolId].signedAt == 0) {
                    return false;
                }
            }
        }

        return true;
    }

    /// @inheritdoc IProtocolManager
    function getUnsignedProtocolsByIDA(
        uint256 idaTokenId,
        address contractAddress
    ) external view returns (uint256[] memory) {
        ProtocolManagerStorage storage $ = _getProtocolManagerStorage();
        uint256[] storage ownerProtos = $.ownerProtocols[contractAddress];

        // First count unsigned protocols
        uint256 count = 0;
        for (uint256 i = 0; i < ownerProtos.length; i++) {
            uint256 protocolId = ownerProtos[i];
            if ($.protocols[protocolId].isActive &&
                $.idaSignRecords[idaTokenId][protocolId].signedAt == 0) {
                count++;
            }
        }

        // Create result array
        uint256[] memory result = new uint256[](count);
        uint256 index = 0;
        for (uint256 i = 0; i < ownerProtos.length; i++) {
            uint256 protocolId = ownerProtos[i];
            if ($.protocols[protocolId].isActive &&
                $.idaSignRecords[idaTokenId][protocolId].signedAt == 0) {
                result[index++] = protocolId;
            }
        }

        return result;
    }

    // ============ Query by TBA Wallet ============

    /// @inheritdoc IProtocolManager
    function getSignRecordsByTBA(address tbaWallet) external view returns (SignRecord[] memory) {
        ProtocolManagerStorage storage $ = _getProtocolManagerStorage();
        return $.tbaSignRecords[tbaWallet];
    }

    /// @inheritdoc IProtocolManager
    function hasSignedProtocolByTBA(address tbaWallet, uint256 protocolId) external view returns (bool) {
        ProtocolManagerStorage storage $ = _getProtocolManagerStorage();
        return $.tbaSignedProtocols[tbaWallet][protocolId];
    }

    // ============ Protocol Queries ============

    /// @inheritdoc IProtocolManager
    function getProtocol(uint256 protocolId) external view returns (Protocol memory) {
        ProtocolManagerStorage storage $ = _getProtocolManagerStorage();
        if (!$.protocolExists[protocolId]) {
            revert ProtocolNotFound(protocolId);
        }
        return $.protocols[protocolId];
    }

    /// @inheritdoc IProtocolManager
    function protocolExists(uint256 protocolId) external view returns (bool) {
        ProtocolManagerStorage storage $ = _getProtocolManagerStorage();
        return $.protocolExists[protocolId];
    }

    /// @inheritdoc IProtocolManager
    function getProtocolsByOwner(address contractAddress) external view returns (uint256[] memory) {
        ProtocolManagerStorage storage $ = _getProtocolManagerStorage();
        return $.ownerProtocols[contractAddress];
    }

    /// @inheritdoc IProtocolManager
    function getProtocolDetailsByOwner(address contractAddress) external view returns (Protocol[] memory) {
        ProtocolManagerStorage storage $ = _getProtocolManagerStorage();
        uint256[] storage protocolIds = $.ownerProtocols[contractAddress];
        uint256 length = protocolIds.length;

        Protocol[] memory protocols = new Protocol[](length);
        for (uint256 i = 0; i < length; i++) {
            protocols[i] = $.protocols[protocolIds[i]];
        }

        return protocols;
    }

    /// @inheritdoc IProtocolManager
    function getActiveProtocolsByOwner(address contractAddress) external view returns (uint256[] memory) {
        ProtocolManagerStorage storage $ = _getProtocolManagerStorage();
        uint256[] storage ownerProtos = $.ownerProtocols[contractAddress];

        // Count active protocols
        uint256 count = 0;
        for (uint256 i = 0; i < ownerProtos.length; i++) {
            if ($.protocols[ownerProtos[i]].isActive) {
                count++;
            }
        }

        // Create result array
        uint256[] memory result = new uint256[](count);
        uint256 index = 0;
        for (uint256 i = 0; i < ownerProtos.length; i++) {
            if ($.protocols[ownerProtos[i]].isActive) {
                result[index++] = ownerProtos[i];
            }
        }

        return result;
    }

    /// @inheritdoc IProtocolManager
    function isProtocolActive(uint256 protocolId) external view returns (bool) {
        ProtocolManagerStorage storage $ = _getProtocolManagerStorage();
        if (!$.protocolExists[protocolId]) {
            return false;
        }
        return $.protocols[protocolId].isActive;
    }

    // ============ Admin Functions ============

    /// @inheritdoc IProtocolManager
    function setProtocolSBT(address sbtAddress) external onlyRole(ADMIN_ROLE) {
        if (sbtAddress == address(0)) revert InvalidAddress();

        // Verify the new SBT contract has granted MINTER_ROLE to this contract
        bytes32 minterRole = IProtocolSBT(sbtAddress).MINTER_ROLE();
        if (!IProtocolSBT(sbtAddress).hasRole(minterRole, address(this))) {
            revert MinterRoleNotGranted(sbtAddress);
        }

        ProtocolManagerStorage storage $ = _getProtocolManagerStorage();
        address oldAddress = $.protocolSBT;
        $.protocolSBT = sbtAddress;

        emit ProtocolSBTUpdated(oldAddress, sbtAddress);
    }

    /// @inheritdoc IProtocolManager
    function getProtocolSBT() external view returns (address) {
        ProtocolManagerStorage storage $ = _getProtocolManagerStorage();
        return $.protocolSBT;
    }

    /// @inheritdoc IProtocolManager
    function pause() external onlyRole(ADMIN_ROLE) {
        _pause();
    }

    /// @inheritdoc IProtocolManager
    function unpause() external onlyRole(ADMIN_ROLE) {
        _unpause();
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
