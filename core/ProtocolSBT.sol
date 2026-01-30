// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {ERC1155Upgradeable} from "@openzeppelin/contracts-upgradeable/token/ERC1155/ERC1155Upgradeable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";

/**
 * @title ProtocolSBT
 * @notice Soul Bound Token for protocol signatures - non-transferable ERC-1155
 * @dev Each tokenId represents a protocol type, users receive amount=1 when signing
 */
contract ProtocolSBT is
    Initializable,
    ERC1155Upgradeable,
    AccessControlUpgradeable,
    UUPSUpgradeable
{
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// @custom:storage-location erc7201:opensci.storage.ProtocolSBT
    struct ProtocolSBTStorage {
        // tokenId => URI
        mapping(uint256 => string) tokenURIs;
        // Track if an address has any SBT
        mapping(address => bool) hasSBT;
        // Track if a tokenId has been minted
        mapping(uint256 => bool) tokenExists;
    }

    // keccak256(abi.encode(uint256(keccak256("opensci.storage.ProtocolSBT")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant ProtocolSBTStorageLocation =
        0x8a0c9d8ec1d9f8b8c1d9f8b8c1d9f8b8c1d9f8b8c1d9f8b8c1d9f8b8c1d9f800;

    function _getProtocolSBTStorage() private pure returns (ProtocolSBTStorage storage $) {
        assembly {
            $.slot := ProtocolSBTStorageLocation
        }
    }

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /**
     * @notice Initialize the contract
     * @param admin Admin address
     * @param defaultURI Default URI for tokens
     */
    function initialize(address admin, string memory defaultURI) public initializer {
        __ERC1155_init(defaultURI);
        __AccessControl_init();
        __UUPSUpgradeable_init();

        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(MINTER_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin);
    }

    /**
     * @notice Mint SBT to an address
     * @dev Only MINTER_ROLE can call this function
     * @param to Recipient address
     * @param tokenId Token ID (protocol type)
     */
    function mint(address to, uint256 tokenId) external onlyRole(MINTER_ROLE) {
        _mint(to, tokenId, 1, "");

        ProtocolSBTStorage storage $ = _getProtocolSBTStorage();
        $.hasSBT[to] = true;
        $.tokenExists[tokenId] = true;
    }

    /**
     * @notice Check if an address has any SBT
     * @param account Address to check
     * @return True if the address has any SBT
     */
    function hasToken(address account) external view returns (bool) {
        ProtocolSBTStorage storage $ = _getProtocolSBTStorage();
        return $.hasSBT[account];
    }

    /**
     * @notice Set URI for a specific token ID
     * @dev Only admin can call this function, token must exist
     * @param tokenId Token ID
     * @param tokenURI URI for the token
     */
    function setTokenURI(uint256 tokenId, string memory tokenURI) external onlyRole(DEFAULT_ADMIN_ROLE) {
        ProtocolSBTStorage storage $ = _getProtocolSBTStorage();
        require($.tokenExists[tokenId], "ProtocolSBT: token does not exist");
        $.tokenURIs[tokenId] = tokenURI;
    }

    /**
     * @notice Get URI for a specific token ID
     * @param tokenId Token ID
     * @return Token URI
     */
    function uri(uint256 tokenId) public view override returns (string memory) {
        ProtocolSBTStorage storage $ = _getProtocolSBTStorage();
        string memory tokenURI = $.tokenURIs[tokenId];

        // Return token-specific URI if set, otherwise return default URI
        if (bytes(tokenURI).length > 0) {
            return tokenURI;
        }
        return super.uri(tokenId);
    }

    /**
     * @notice Override _update to make tokens non-transferable (SBT)
     * @dev Only minting is allowed, transfers are disabled
     */
    function _update(
        address from,
        address to,
        uint256[] memory ids,
        uint256[] memory values
    ) internal override {
        // Only allow minting (from == address(0))
        // Disallow transfers and burns
        require(from == address(0), "ProtocolSBT: token is non-transferable");

        super._update(from, to, ids, values);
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
     * @notice Required override for multiple inheritance
     */
    function supportsInterface(bytes4 interfaceId)
        public
        view
        override(ERC1155Upgradeable, AccessControlUpgradeable)
        returns (bool)
    {
        return super.supportsInterface(interfaceId);
    }

    function name() public view returns (string memory) {
        return "IDA ASSIGNMENT";
    }

    function symbol() public view returns (string memory) {
        return "IDAA";
    }
}
