// SPDX-License-Identifier: MIT
pragma solidity 0.7.6;

contract Bank {
    mapping(address => uint256) public balances;

    function deposit(uint256 amount) external {
        balances[msg.sender] = balances[msg.sender] + amount;
    }

    function withdraw(uint256 amount) external {
        balances[msg.sender] = balances[msg.sender] - amount;
    }
}
