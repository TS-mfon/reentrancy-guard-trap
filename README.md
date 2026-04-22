# Reentrancy Guard Trap

A Drosera trap that detects reentrancy attacks by monitoring contract balance drops and reentrancy guard storage slot anomalies.

## Real-World Hack: Curve Finance Vyper Reentrancy ($70M Loss)

In July 2023, multiple Curve Finance pools were exploited for approximately **$70 million** due to a reentrancy vulnerability in the Vyper compiler (versions 0.2.15, 0.2.16, and 0.3.0). The Vyper compiler's `@nonreentrant` decorator was broken -- it failed to properly enforce the reentrancy lock, allowing attackers to re-enter pool functions during execution and drain funds. The affected pools included alETH-ETH, msETH-ETH, and pETH-ETH, among others.

The attack was devastating because reentrancy guards are one of the most fundamental security mechanisms in smart contracts. When the guard itself is broken at the compiler level, every contract compiled with the vulnerable version becomes exploitable. The telltale sign was a **massive balance drop** (>50%) in a single block combined with the reentrancy guard storage slot being stuck in the "entered" state across multiple blocks.

## Attack Vector: Reentrancy Exploitation

Reentrancy attacks follow this pattern:

1. **Attacker calls a vulnerable external function** on the target contract -- typically a `withdraw`, `swap`, or `redeem` function that sends ETH or tokens before updating internal state.
2. **During the token/ETH transfer, the attacker's contract receives a callback** (via `receive()`, `fallback()`, or a token hook like `onERC721Received`).
3. **The attacker's callback re-enters the same function** before the first invocation has finished updating its state. Since the state still reflects the pre-withdrawal values, the attacker can withdraw again.
4. **The cycle repeats** -- the attacker drains the contract by repeatedly re-entering the vulnerable function until the contract is empty.
5. **State finally updates** -- but by then, the contract has been drained far beyond what the attacker's actual balance would have allowed.

The observable signals:
- **A >50% balance drop in a single block** -- reentrancy drains are fast and large
- **The reentrancy guard stuck at "entered" (value 2)** -- if the guard is broken or bypassed, it may remain in the locked state across blocks

## How the Trap Works

### Data Collection (`collect()`)

Every block, the trap reads two pieces of data:

- **`contractBalance`** -- The WETH balance of the monitored contract (CRV token at `0xD533a949740bb3306d119CC777fa900bA034cd52`), measured via `IERC20.balanceOf()` on WETH (`0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2`)
- **`reentrancySlot`** -- The raw value of storage slot 0, which is the conventional location for OpenZeppelin's reentrancy guard `_status` variable (1 = not entered, 2 = entered)
- **`blockNumber`** -- The current block number

The reentrancy slot is read directly via `sload(0)` in assembly, reading from the trap's own shadow fork state. If the balance call reverts, the value defaults to zero.

### Trigger Logic (`shouldRespond()`)

The trap compares current and previous block data and triggers on two conditions:

**Condition 1: Balance Drop > 50%**

```
drop = previous_balance - current_balance
drop_bps = (drop * 10000) / previous_balance
TRIGGER if drop_bps > 5000 (50%)
```

A 50%+ balance drop in a single block is the hallmark of a reentrancy drain. Normal withdrawals, even large whale withdrawals, rarely cause this magnitude of drop in a single block.

**Condition 2: Reentrancy Guard Stuck in "Entered" State**

```
TRIGGER if current_reentrancySlot == 2
         AND previous_reentrancySlot == 2
```

In OpenZeppelin's `ReentrancyGuard`, the `_status` variable is set to 2 ("entered") when a function with the `nonReentrant` modifier is executing, and reset to 1 ("not entered") when it returns. If the guard is observed at value 2 across two consecutive blocks, the function never properly returned -- indicating either a stuck transaction, a broken guard (as in the Vyper bug), or active exploitation.

## Threshold Values

| Parameter | Value | Rationale |
|-----------|-------|-----------|
| `BALANCE_DROP_BPS` | 5000 (50%) | Reentrancy drains are aggressive -- they typically extract the majority of a contract's balance in a single transaction. A 50% threshold catches active drains while avoiding false positives from large but legitimate withdrawals. |
| `REENTRANCY_GUARD_SLOT` | 0 | Storage slot 0 is the conventional location for OpenZeppelin's `_status` variable in `ReentrancyGuard`. Other implementations may use different slots. |
| Guard "entered" value | 2 | OpenZeppelin convention: `_NOT_ENTERED = 1`, `_ENTERED = 2`. A persistent value of 2 across blocks means the guard never reset. |
| `block_sample_size` | 10 | Provides a 10-block window for comparison. Reentrancy attacks typically complete within 1-2 blocks, so this gives ample coverage. |

## Configuration (`drosera.toml`)

```toml
ethereum_rpc = "https://ethereum-hoodi-rpc.publicnode.com"
drosera_rpc = "https://relay.hoodi.drosera.io"
eth_chain_id = 560048
drosera_address = "0x91cB447BaFc6e0EA0F4Fe056F5a9b1F14bb06e5D"

[traps.reentrancy_guard_trap]
path = "out/ReentrancyGuardTrap.sol/ReentrancyGuardTrap.json"
response_contract = "0x0000000000000000000000000000000000000000"
response_function = "emergencyPause()"
cooldown_period_blocks = 33
min_number_of_operators = 1
max_number_of_operators = 2
block_sample_size = 10
private_trap = false
whitelist = []
```

| Field | Description |
|-------|-------------|
| `ethereum_rpc` | RPC endpoint for the Ethereum chain being monitored (Hoodi testnet) |
| `drosera_rpc` | RPC endpoint for the Drosera relay network |
| `eth_chain_id` | Chain ID of the target network |
| `drosera_address` | Address of the Drosera protocol contract |
| `path` | Path to the compiled trap artifact (produced by `forge build`) |
| `response_contract` | Address of the contract to call when the trap triggers (set to zero address as placeholder) |
| `response_function` | Function signature to call on the response contract |
| `cooldown_period_blocks` | Minimum blocks between consecutive responses (prevents spam) |
| `min_number_of_operators` | Minimum Drosera operators required to reach consensus |
| `max_number_of_operators` | Maximum operators that can participate |
| `block_sample_size` | Number of consecutive blocks to collect data for |
| `private_trap` | Whether this trap is restricted to whitelisted operators |

## Architecture

```
+---------------------+         +---------------------+
| Monitored Contract  |         |   WETH Token        |
| 0xD533a9497...      |         | 0xC02aaA39b2...     |
| (CRV Token)         |         |                     |
+----------+----------+         +----------+----------+
           |                               |
  sload(slot 0)                   balanceOf(contract)
  (reentrancy guard)                       |
           v                               v
+----------+-------------------------------+----------+
|              ReentrancyGuardTrap                    |
|                                                     |
|  collect():                                         |
|  - contractBalance (WETH held by contract)          |
|  - reentrancySlot  (guard state: 1 or 2)           |
|  - blockNumber                                      |
+-------------------------+---------------------------+
                          |
                          v
+-------------------------+---------------------------+
|              shouldRespond()                        |
|                                                     |
|  Block N vs Block N-1:                              |
|  - Balance drop > 50%?             --> TRIGGER      |
|  - Guard stuck at 2 (entered)?     --> TRIGGER      |
+-------------------------+---------------------------+
                          |
                          | if triggered
                          v
               +----------+----------+
               |  Response Contract   |
               |  emergencyPause()    |
               +---------------------+
```

## Build

```bash
npm install && forge build
```

## Test

```bash
forge test
```

## Dry Run

```bash
drosera dryrun
```

## Deploy

```bash
export DROSERA_PRIVATE_KEY=<your-private-key>
drosera apply
```

## License

MIT
