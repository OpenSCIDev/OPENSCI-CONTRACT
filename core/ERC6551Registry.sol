// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title ERC6551Registry
 * @notice Registry for deploying token bound accounts (ERC-6551)
 * @dev Implements the official ERC-6551 Registry interface with token data appended to bytecode
 */
contract ERC6551Registry {
    /**
     * @notice Error thrown when account creation fails
     */
    error InitializationFailed();

    /**
     * @notice Emitted when a new account is created
     */
    event ERC6551AccountCreated(
        address account,
        address indexed implementation,
        bytes32 salt,
        uint256 chainId,
        address indexed tokenContract,
        uint256 indexed tokenId
    );

    /**
     * @notice Creates a token bound account for an NFT
     * @param implementation The address of the ERC-6551 account implementation
     * @param salt A salt value for deterministic address generation
     * @param chainId The chain ID where the NFT exists
     * @param tokenContract The address of the NFT contract
     * @param tokenId The token ID of the NFT
     * @return newAccount The address of the created account
     */
    function createAccount(
        address implementation,
        bytes32 salt,
        uint256 chainId,
        address tokenContract,
        uint256 tokenId
    ) external returns (address newAccount) {
        // Compute unique salt from all parameters to avoid collisions
        bytes32 computedSalt = keccak256(abi.encodePacked(salt, chainId, tokenContract, tokenId));

        // Get creation code with token data appended
        bytes memory code = _creationCode(implementation, salt, chainId, tokenContract, tokenId);

        assembly {
            newAccount := create2(0, add(code, 0x20), mload(code), computedSalt)
        }

        if (newAccount == address(0)) revert InitializationFailed();

        emit ERC6551AccountCreated(newAccount, implementation, salt, chainId, tokenContract, tokenId);
    }

    /**
     * @notice Computes the deterministic address of a token bound account
     * @param implementation The address of the ERC-6551 account implementation
     * @param salt A salt value for deterministic address generation
     * @param chainId The chain ID where the NFT exists
     * @param tokenContract The address of the NFT contract
     * @param tokenId The token ID of the NFT
     * @return The computed address of the account
     */
    function account(
        address implementation,
        bytes32 salt,
        uint256 chainId,
        address tokenContract,
        uint256 tokenId
    ) external view returns (address) {
        // Compute unique salt from all parameters (must match createAccount)
        bytes32 computedSalt = keccak256(abi.encodePacked(salt, chainId, tokenContract, tokenId));

        bytes memory code = _creationCode(implementation, salt, chainId, tokenContract, tokenId);

        bytes32 hash = keccak256(
            abi.encodePacked(
                bytes1(0xff),
                address(this),
                computedSalt,
                keccak256(code)
            )
        );

        return address(uint160(uint256(hash)));
    }

    /**
     * @dev Returns the creation code for the ERC-6551 proxy with token data
     *
     * ERC-6551 standard bytecode structure:
     * Creation code (161 bytes total):
     * - Constructor: 10 bytes (copies 0xad=173 bytes from offset 0x0a)
     * - Runtime proxy code: 45 bytes (10 + 20 + 15)
     * - Salt: 32 bytes
     * - ChainId: 32 bytes
     * - TokenContract: 32 bytes
     * - TokenId: 32 bytes
     *
     * Runtime code layout (deployed: 173 bytes):
     * [0x00-0x09]: Proxy prefix (10 bytes)
     * [0x0a-0x1d]: Implementation address (20 bytes)
     * [0x1e-0x2c]: Proxy suffix (15 bytes)
     * [0x2d-0x4c]: Salt (32 bytes)
     * [0x4d-0x6c]: ChainId (32 bytes)
     * [0x6d-0x8c]: TokenContract (32 bytes)
     * [0x8d-0xac]: TokenId (32 bytes)
     *
     * ERC6551Account.token() reads from offset 0x4d (77):
     * - extcodecopy(address(), footer, 0x4d, 0x60)
     * - Returns: chainId (32) + tokenContract (32) + tokenId (32)
     */
    function _creationCode(
        address implementation,
        bytes32 salt,
        uint256 chainId,
        address tokenContract,
        uint256 tokenId
    ) private pure returns (bytes memory) {
        return abi.encodePacked(
            // Constructor bytecode:
            // 3d       RETURNDATASIZE (push 0)
            // 60 ad    PUSH1 0xad (173 bytes - runtime length)
            // 80       DUP1
            // 60 0a    PUSH1 0x0a (offset in creation code)
            // 3d       RETURNDATASIZE (push 0 - destination)
            // 39       CODECOPY
            // 81       DUP2
            // f3       RETURN
            hex"3d60ad80600a3d3981f3",
            // ERC-1167 proxy runtime code (45 bytes):
            hex"363d3d373d3d3d363d73",
            implementation,
            hex"5af43d82803e903d91602b57fd5bf3",
            // Token bound data (128 bytes):
            salt,
            chainId,
            uint256(uint160(tokenContract)),
            tokenId
        );
    }
}
