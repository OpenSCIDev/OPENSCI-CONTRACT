// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {IERC721} from "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import {IERC1155} from "@openzeppelin/contracts/token/ERC1155/IERC1155.sol";
import {IERC721Receiver} from "@openzeppelin/contracts/token/ERC721/IERC721Receiver.sol";
import {IERC1155Receiver} from "@openzeppelin/contracts/token/ERC1155/IERC1155Receiver.sol";

/**
 * @title ERC6551Account
 * @notice Token Bound Account implementation for ERC-6551
 * @dev Implements a smart contract wallet that is owned by an NFT
 */
contract ERC6551Account is IERC165, IERC721Receiver, IERC1155Receiver {
    /**
     * @notice Error thrown when caller is not authorized
     */
    error NotAuthorized();

    /**
     * @notice Error thrown when execution fails
     */
    error ExecutionFailed();

    /**
     * @notice Emitted when a transaction is executed
     */
    event TransactionExecuted(address indexed to, uint256 value, bytes data);

    /**
     * @notice Returns the token that owns this account
     * @return chainId The chain ID of the token
     * @return tokenContract The contract address of the token
     * @return tokenId The token ID
     */
    function token() public view returns (uint256 chainId, address tokenContract, uint256 tokenId) {
        bytes memory footer = new bytes(0x60);

        assembly {
            extcodecopy(address(), add(footer, 0x20), 0x4d, 0x60)
        }

        return abi.decode(footer, (uint256, address, uint256));
    }

    /**
     * @notice Returns the owner of this account
     * @return The address of the token owner
     */
    function owner() public view returns (address) {
        (uint256 chainId, address tokenContract, uint256 tokenId) = token();
        
        if (chainId != block.chainid) return address(0);

        return IERC721(tokenContract).ownerOf(tokenId);
    }

    /**
     * @notice Executes a transaction from this account
     * @param to The target address
     * @param value The amount of ETH to send
     * @param data The calldata to send
     * @return result The return data from the call
     */
    function execute(
        address to,
        uint256 value,
        bytes calldata data
    ) external payable returns (bytes memory result) {
        if (msg.sender != owner()) revert NotAuthorized();

        bool success;
        (success, result) = to.call{value: value}(data);

        if (!success) {
            assembly {
                revert(add(result, 32), mload(result))
            }
        }

        emit TransactionExecuted(to, value, data);
    }

    /**
     * @notice Batch execute multiple transactions
     * @param targets Array of target addresses
     * @param values Array of ETH amounts
     * @param datas Array of calldatas
     * @return results Array of return data
     */
    function executeBatch(
        address[] calldata targets,
        uint256[] calldata values,
        bytes[] calldata datas
    ) external payable returns (bytes[] memory results) {
        if (msg.sender != owner()) revert NotAuthorized();
        
        uint256 length = targets.length;
        results = new bytes[](length);

        for (uint256 i = 0; i < length; i++) {
            bool success;
            (success, results[i]) = targets[i].call{value: values[i]}(datas[i]);

            if (!success) {
                bytes memory result = results[i];
                assembly {
                    revert(add(result, 32), mload(result))
                }
            }

            emit TransactionExecuted(targets[i], values[i], datas[i]);
        }
    }

    /**
     * @notice ERC-721 token receiver callback
     */
    function onERC721Received(
        address,
        address,
        uint256,
        bytes calldata
    ) external pure override returns (bytes4) {
        return IERC721Receiver.onERC721Received.selector;
    }

    /**
     * @notice ERC-1155 single token receiver callback
     */
    function onERC1155Received(
        address,
        address,
        uint256,
        uint256,
        bytes calldata
    ) external pure override returns (bytes4) {
        return IERC1155Receiver.onERC1155Received.selector;
    }

    /**
     * @notice ERC-1155 batch token receiver callback
     */
    function onERC1155BatchReceived(
        address,
        address,
        uint256[] calldata,
        uint256[] calldata,
        bytes calldata
    ) external pure override returns (bytes4) {
        return IERC1155Receiver.onERC1155BatchReceived.selector;
    }

    /**
     * @notice ERC-165 interface support
     */
    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return
            interfaceId == type(IERC165).interfaceId ||
            interfaceId == type(IERC721Receiver).interfaceId ||
            interfaceId == type(IERC1155Receiver).interfaceId;
    }

    /**
     * @notice Allows the account to receive ETH
     */
    receive() external payable {}
}
