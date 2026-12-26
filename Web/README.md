# Web

[← Main index](../README.md)

![nitely preview-to-service-worker flow](nitely.svg)

![Animated category transitions](../assets/category-transitions.gif)

The Web category contains one solved challenge: **nitely**, a stored-preview and service-worker chain that turns a preview feature into access to moderator-only content.

## Challenge table

| Challenge | Core concepts | Summary | Writeup |
| --- | --- | --- | --- |
| **nitely** | Stored HTML, same-origin proxying, service workers, moderator review | Trace how submitted preview content reaches an unsafe same-origin response, replaces the worker behavior, and reads a protected page during moderator review. | [nitely](nitely.md) |

## What to focus on

The exploit is a chain rather than a single sink: preview rendering creates the injection opportunity, same-origin behavior makes the response security-sensitive, and service-worker scope allows later requests to be intercepted. The writeup separates observed challenge behavior from reconstructed local preview code and discusses mitigations.

## Connect with Me

[LinkedIn](https://www.linkedin.com/in/abdelrhman-islam) · [YouTube](https://www.youtube.com/@3brhman_Islam) · [GitHub](https://github.com/AbdelrhmanIslam) · [Medium](https://medium.com/@abdelrhman.islam)
