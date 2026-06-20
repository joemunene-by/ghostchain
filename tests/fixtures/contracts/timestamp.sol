// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

contract Lottery {
    address public winner;

    function draw(address[] calldata players) external {
        uint256 random = uint256(keccak256(abi.encodePacked(block.timestamp)));
        if (block.timestamp % 2 == 0) {
            winner = players[random % players.length];
        }
    }
}
