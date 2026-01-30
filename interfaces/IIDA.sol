// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title IIDA
 * @notice Interface for Intellectual Data Asset NFTs representing research projects
 */
interface IIDA {

    // ============ Events ============

    /// @notice Emitted when a new IDA is created
    event IDACreated(uint256 indexed tokenId, address indexed to, address wallet, string metadataURI);

    // ============ Errors ============

    /// @notice Thrown when the caller is not authorized
    error Unauthorized();

    /// @notice Thrown when the token does not exist
    error TokenNotFound(uint256 tokenId);

    /// @notice Thrown when the address is invalid (zero address)
    error InvalidAddress();

    /// @notice Thrown when the metadata URI is empty
    error InvalidMetadataURI();

    /// @notice Thrown when the IDAManager is not set
    error IDAManagerNotSet();

    // ============ Functions ============

    /**
     * @notice Creates a new IDA NFT for a research project
     * @param to The address to mint the IDA to
     * @param metadataURI The metadata URI containing project details
     * @return tokenId The minted token ID
     * @return wallet The ERC-6551 wallet address for this IDA
     */
    function createIDA(
        address to,
        string calldata metadataURI
    ) external returns (uint256 tokenId, address wallet);

    /**
     * @notice Gets the ERC-6551 wallet address for an IDA
     * @param tokenId The IDA token ID
     * @return The wallet address
     */
    function getWallet(uint256 tokenId) external view returns (address);

    /**
     * @notice Sets the IDAManager contract address
     * @param idaManager The IDAManager contract address
     */
    function setIDAManager(address idaManager) external;

    /**
     * @notice Gets the IDAManager contract address
     * @return The IDAManager contract address
     */
    function getIDAManager() external view returns (address);
}
