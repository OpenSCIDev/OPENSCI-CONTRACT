// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {ERC721Upgradeable} from "@openzeppelin/contracts-upgradeable/token/ERC721/ERC721Upgradeable.sol";
import {ERC721URIStorageUpgradeable} from "@openzeppelin/contracts-upgradeable/token/ERC721/extensions/ERC721URIStorageUpgradeable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {ReentrancyGuardUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/ReentrancyGuardUpgradeable.sol";
import {IIDA} from "../interfaces/IIDA.sol";
import {IIDAManager} from "../interfaces/IIDAManager.sol";
import {ERC6551Registry} from "./ERC6551Registry.sol";

/**
 * @title IDA
 * @notice Intellectual Data Asset - Main project NFT with ERC-6551 wallet
 * @dev Creates project NFTs with ERC-6551 token bound accounts
 */
contract IDA is
    Initializable,
    ERC721Upgradeable,
    ERC721URIStorageUpgradeable,
    AccessControlUpgradeable,
    PausableUpgradeable,
    ReentrancyGuardUpgradeable,
    UUPSUpgradeable,
    IIDA
{
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// @custom:storage-location erc7201:opensec.storage.IDA
    struct IDAStorage {
        uint256 nextTokenId;
        // ERC-6551 related
        address erc6551Registry;
        address erc6551AccountImplementation;
        // Project data
        mapping(uint256 => address) projectWallets; // tokenId => ERC6551 wallet
        // IDAManager contract address
        address idaManager;
    }

    // keccak256(abi.encode(uint256(keccak256("opensec.storage.IDA")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant IDAStorageLocation =
        0xa1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a100;

    function _getIDAStorage() private pure returns (IDAStorage storage $) {
        assembly {
            $.slot := IDAStorageLocation
        }
    }

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(
        address admin,
        address _erc6551Registry,
        address _erc6551AccountImpl,
        address _idaManager
    ) public initializer {
        __ERC721_init("Idea & Data Asset", "IDA");
        __ERC721URIStorage_init();
        __AccessControl_init();
        __Pausable_init();
        __ReentrancyGuard_init();
        __UUPSUpgradeable_init();

        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(MINTER_ROLE, admin);
        _grantRole(PAUSER_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);

        IDAStorage storage $ = _getIDAStorage();
        $.nextTokenId = 1;
        $.erc6551Registry = _erc6551Registry;
        $.erc6551AccountImplementation = _erc6551AccountImpl;

        // If idaManager address is provided, set it and grant MINTER_ROLE
        if (_idaManager != address(0)) {
            $.idaManager = _idaManager;
            _grantRole(MINTER_ROLE, _idaManager);
        }
    }

    /**
     * @notice Creates a new IDA project with ERC-6551 wallet
     * @dev Only callable by addresses with MINTER_ROLE (IDAManager contract)
     * @param to The address to mint the IDA to (project party)
     * @param metadataURI The metadata URI containing project details
     * @return tokenId The minted IDA token ID
     * @return wallet The ERC-6551 wallet address
     */
    function createIDA(
        address to,
        string calldata metadataURI
    ) external whenNotPaused nonReentrant onlyRole(MINTER_ROLE) returns (uint256 tokenId, address wallet) {
        require(to != address(0), "IDA: zero address");
        require(bytes(metadataURI).length > 0, "IDA: empty metadata URI");

        IDAStorage storage $ = _getIDAStorage();
        tokenId = $.nextTokenId++;

        // Mint IDA NFT
        _safeMint(to, tokenId);
        _setTokenURI(tokenId, metadataURI);

        // Create ERC-6551 wallet
        wallet = ERC6551Registry($.erc6551Registry).createAccount(
            $.erc6551AccountImplementation,
            bytes32(tokenId), // Use tokenId as salt
            block.chainid,
            address(this),
            tokenId
        );

        $.projectWallets[tokenId] = wallet;
        return (tokenId, wallet);
    }

    /**
     * @notice Gets the ERC-6551 wallet address for an IDA
     * @param tokenId The IDA token ID
     * @return The wallet address
     */
    function getWallet(uint256 tokenId) external view returns (address) {
        require(_exists(tokenId), "IDA: token does not exist");
        IDAStorage storage $ = _getIDAStorage();
        return $.projectWallets[tokenId];
    }

    /**
     * @notice Sets the IDAManager contract address
     * @dev Only callable by admin. Also grants MINTER_ROLE to the new IDAManager.
     * @param _idaManager The IDAManager contract address
     */
    function setIDAManager(address _idaManager) external onlyRole(DEFAULT_ADMIN_ROLE) {
        require(_idaManager != address(0), "IDA: IDAManager is zero address");

        IDAStorage storage $ = _getIDAStorage();

        // Revoke MINTER_ROLE from old IDAManager if exists
        if ($.idaManager != address(0)) {
            _revokeRole(MINTER_ROLE, $.idaManager);
        }

        $.idaManager = _idaManager;

        // Grant MINTER_ROLE to new IDAManager
        _grantRole(MINTER_ROLE, _idaManager);
    }

    /**
     * @notice Gets the IDAManager contract address
     * @return The IDAManager contract address
     */
    function getIDAManager() external view returns (address) {
        IDAStorage storage $ = _getIDAStorage();
        return $.idaManager;
    }

    /**
     * @notice Pauses all token operations
     */
    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    /**
     * @notice Unpauses all token operations
     */
    function unpause() external onlyRole(PAUSER_ROLE) {
        _unpause();
    }

    /**
     * @notice Checks if a token exists
     */
    function _exists(uint256 tokenId) internal view returns (bool) {
        return _ownerOf(tokenId) != address(0);
    }

    /**
     * @notice Override _update to implement transfer restrictions based on IDA status
     * @dev Checks IDAManager.isTransferable() for non-mint/burn operations
     *      Also notifies IDAManager to update owner indices after successful transfer
     */
    function _update(
        address to,
        uint256 tokenId,
        address auth
    ) internal override(ERC721Upgradeable) returns (address) {
        address from = _ownerOf(tokenId);

        // Allow minting (from == address(0)) and burning (to == address(0))
        // For transfers, check if transferable via IDAManager
        if (from != address(0) && to != address(0)) {
            IDAStorage storage $ = _getIDAStorage();
            // Fix #4: Disallow transfers even if idaManager is not set
            require($.idaManager != address(0), "IDA: manager not configured");
            require(
                IIDAManager($.idaManager).isTransferable(tokenId),
                "IDA: token is not transferable"
            );
        }

        // Execute the actual transfer
        address previousOwner = super._update(to, tokenId, auth);

        // Fix #1: Callback IDAManager to update owner index after successful transfer
        if (from != address(0) && to != address(0)) {
            IDAStorage storage $ = _getIDAStorage();
            IIDAManager($.idaManager).onIDATransferred(tokenId, from, to);
        }

        return previousOwner;
    }

    /**
     * @notice Required override for UUPS pattern
     */
    function _authorizeUpgrade(address newImplementation)
        internal
        override
        onlyRole(UPGRADER_ROLE)
    {}

    /**
     * @notice Required overrides for multiple inheritance
     */
    function tokenURI(uint256 tokenId)
        public
        view
        override(ERC721Upgradeable, ERC721URIStorageUpgradeable)
        returns (string memory)
    {
        return super.tokenURI(tokenId);
    }

    function supportsInterface(bytes4 interfaceId)
        public
        view
        override(ERC721Upgradeable, ERC721URIStorageUpgradeable, AccessControlUpgradeable)
        returns (bool)
    {
        return super.supportsInterface(interfaceId);
    }
}
