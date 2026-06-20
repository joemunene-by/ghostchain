// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title A safe, locked-pragma example contract.
/// @notice Demonstrates checks-effects-interactions and msg.sender auth.
contract SafeVault {
    address public immutable owner;
    mapping(address => uint256) private balances;

    constructor() {
        owner = msg.sender;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient");
        // Effects before interaction.
        balances[msg.sender] -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
    }

    function balanceOf(address account) external view returns (uint256) {
        return balances[account];
    }

    function rescue(address payable to, uint256 amount) external onlyOwner {
        (bool ok, ) = to.call{value: amount}("");
        require(ok, "rescue failed");
    }
}
