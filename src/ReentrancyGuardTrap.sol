// SPDX-License-Identifier: MIT
pragma solidity ^0.8.12;

import {Trap} from "drosera-contracts/Trap.sol";
import {IERC20} from "forge-std/interfaces/IERC20.sol";

/// @title ReentrancyGuardTrap
/// @notice Detects reentrancy attack patterns (Curve Vyper style)
/// @dev Monitors contract balance and storage slot for reentrancy lock state

struct CollectOutput {
    uint256 contractBalance;
    uint256 reentrancySlot;
    uint256 blockNumber;
}

contract ReentrancyGuardTrap is Trap {
    // Contract to monitor for reentrancy
    address public constant MONITORED_CONTRACT = 0xD533a949740bb3306d119CC777fa900bA034cd52; // CRV
    address public constant MONITORED_TOKEN = 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2; // WETH

    // Storage slot 0 is commonly used for reentrancy guards (OpenZeppelin _status)
    uint256 public constant REENTRANCY_GUARD_SLOT = 0;

    // If balance drops >50% in one block, likely reentrancy drain
    uint256 public constant BALANCE_DROP_BPS = 5000;

    constructor() {}

    function collect() external view override returns (bytes memory) {
        uint256 balance;
        uint256 guardValue;

        try IERC20(MONITORED_TOKEN).balanceOf(MONITORED_CONTRACT) returns (uint256 bal) {
            balance = bal;
        } catch {
            balance = 0;
        }

        // Read the reentrancy guard storage slot
        // In OpenZeppelin, _status at slot 0: 1 = not entered, 2 = entered
        bytes32 slotValue;
        assembly {
            // Note: this reads from the current (shadow fork) state
            slotValue := sload(REENTRANCY_GUARD_SLOT)
        }
        guardValue = uint256(slotValue);

        return abi.encode(CollectOutput({
            contractBalance: balance,
            reentrancySlot: guardValue,
            blockNumber: block.number
        }));
    }

    function shouldRespond(
        bytes[] calldata data
    ) external pure override returns (bool, bytes memory) {
        if (data.length < 2) return (false, bytes(""));

        CollectOutput memory current = abi.decode(data[0], (CollectOutput));
        CollectOutput memory previous = abi.decode(data[1], (CollectOutput));

        // Detect massive balance drop (potential drain from reentrancy)
        if (previous.contractBalance > 0 && current.contractBalance < previous.contractBalance) {
            uint256 drop = previous.contractBalance - current.contractBalance;
            uint256 dropBps = (drop * 10000) / previous.contractBalance;

            if (dropBps > BALANCE_DROP_BPS) {
                return (true, bytes("Reentrancy drain detected: >50% balance drop in single block"));
            }
        }

        // Detect reentrancy guard anomaly
        // OpenZeppelin: 1 = not entered, 2 = entered
        // If we observe the guard stuck at 2 across blocks, something is wrong
        if (current.reentrancySlot == 2 && previous.reentrancySlot == 2) {
            return (true, bytes("Reentrancy guard stuck in entered state"));
        }

        return (false, bytes(""));
    }
}
