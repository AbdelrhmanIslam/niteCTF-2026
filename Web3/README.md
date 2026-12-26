# Web3

[← Main index](../README.md)

![Animated category carousel](../assets/category-transitions.gif)

Two solved EVM challenges are collected here. Both reward tracing state across contract boundaries: one breaks token/reserve accounting, while the other repeats a collateral release through stale bridge state and reentrancy.

## Challenge table

| Challenge | Core concepts | Summary | Writeup |
| --- | --- | --- | --- |
| **Hook's Exchange Service** | AMM reserves, token units, hook rebates, Vault accounting | A rebate is calculated in input-token units but paid in output-token units. Repeated round trips drain real WETH faster than virtual reserves reflect it. | [Hook's Exchange Service](Hook%27s%20Exchange%20Service.md) |
| **Nitecoin** | Unrestricted minting, liquidation, bridge state, reentrancy | Mint debt tokens to trigger liquidation, then exploit pending delivery and an external ETH call before collateral accounting is updated. | [Nitecoin](Nitecoin.md) |

## Diagrams

The Hook's Exchange Service writeup visualizes the gap between real token balances and pool reserves. Nitecoin's diagram follows the Pool → Bridge → Vault call chain and highlights the point where pending state remains reusable.

## Connect with Me

[LinkedIn](https://www.linkedin.com/in/abdelrhman-islam) · [YouTube](https://www.youtube.com/@3brhman_Islam) · [GitHub](https://github.com/AbdelrhmanIslam) · [Medium](https://medium.com/@abdelrhman.islam)
