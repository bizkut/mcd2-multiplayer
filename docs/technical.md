# How it works

One payload runs on every console. It answers the online requests of its own game on `127.0.0.1` and changes the running game in
memory so that it asks there. Files of the game are never changed. The host's game runs as the server of the match.

```
Console A (host)                         Console B, C, D
  game <-> mcd2-server  <-- TLS, DTLS -->  mcd2-server <-> game
                 \\                         //
                  tracker (finds consoles, sees no heroes)
```

- **Heroes** are stored only by their owner's console. The host gets a copy for the match, and sends every save back to the owner.
- **The party code** never leaves the consoles. Both derive a lookup id and a secret from it (PBKDF2), and the secret proves the code in the
  TLS handshake. After that the consoles use a fresh random key.
- **The tracker** ([mcd2-directory](https://github.com/bizkut/mcd2-directory)) tells a friend where the host of an id is, and suggests
  strangers to each other. It sees the address of a console, for matchmaking level, story progress and difficulty, and for its front page the
  number of players, whether the game is public, and the area.
- **When the host leaves**, a console that was named in advance takes over the party with the same code.

The addresses in `src/patcher.c` and `src/host_patch.c` belong to version 01.100.100. The payload compares the game with them first and
writes nothing into any other version. On newer firmware the normal way to write into another process does not work;
then the payload writes to the physical page, after checking that it holds the same bytes. The log says which way it uses.

## Connections

The payload uses TCP 8092 and UDP 8093 to 8095. It asks the router to open them (NAT-PMP or UPnP).

| | Host can be reached | Host cannot be reached |
| --- | --- | --- |
| **Guest can be reached** | direct | direct; the host connects to the guest |
| **Guest cannot be reached** | direct | through both routers at once, otherwise Cloudflare's relay |

The last case works for party codes, not yet for matchmaking. Everything between consoles is encrypted, also through the relay. The relay has a
monthly limit.

## Settings

`/data/mcd2-server/server.conf`, one `name=value` per line. Without the file the built-in values apply. With a file, **only** what it
contains applies, except for `tracker`. So start from [`server.conf.example`](../server.conf.example).

| Name | Built in | Meaning |
| --- | --- | --- |
| `bind` | `0.0.0.0` | Address to listen on. Other consoles need `0.0.0.0`. |
| `port` | `8092` | TCP port; the three after it are for UDP. |
| `patch` | `true` | Prepare the game. |
| `host_patches` | `true` | Allow this console to host. |
| `port_map` | `auto` | `auto`, the router's address, or leave it out. |
| `tracker` | `md2.ps5.pw` | One or more servers, separated by commas, tried in this order. The live community server also applies when the line is missing. Empty (`tracker=`): no server, so neither party codes nor matchmaking. |
| `mode` | `lan` | `offline` turns all online parts off. Needs `host_patches=false` and no `port_map` or `tracker`. |
| `data_dir` | `/data/mcd2-server` | Where heroes and the identity of this console are. |
| `advertise` | | LAN address of this console; only for fixed pairs. |
| `peer` | | Fixed pair without a tracker: `ID,https://ADDRESS:PORT,KEY`, or `ID,guest,KEY` for a guest without a fixed address. `KEY` is 64 hexadecimal digits, the same on both consoles. `ID` is the `id` in the other console's `identity.json`. |
| `dial` | `false` | This console only connects to others; for a fixed pair over the Internet. |

Never publish `identity.json` or a `server.conf` with keys.

## Output

A loader on port 9021 usually returns what the payload prints, as long as the connection stays open:

```sh
nc PS5_ADDRESS 9021 < mcd2-server.elf
```

It contains no codes or keys, but it can contain addresses and ids. Remove them before you post it.
