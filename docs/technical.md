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

## Parties and hosting

- **By code:** only who has the code can join, at most four players. The party setting "Anyone can join" of the game is ignored.
- **Matchmaking:** running public games come first, then other players who search. It prefers players at the same point of the story, then the same
  difficulty, a similar level and the same country, and accepts more difference the longer it takes. A game on Low is only offered to
  players on Low. After 105 seconds without a result the player gets an own public game that others can join.
- **Who hosts when two search:** the one who can be reached. If both can, the one who is not on Low, else the one less far in the story.
- **When the host leaves or is silent for 30 seconds:** a console that the host named in advance takes over the party with the same code.
  Everybody returns to camp, after the last save or 8 seconds at most. With two or more players left, the next mission starts by itself 8
  seconds later, as soon as all are connected.
- **Level scaling** is the game's own: it uses the average threat level of the group (level / 5, rounded up).

## Preparing the game

About 20 seconds after the start, when the game has loaded its first world, the payload writes its changes into the game's memory. It
does this once per start of the game, and again after every restart.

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

## Protection against other consoles

Everything that another console sends is checked as if it came from an attacker.

- **Identity:** the id of a console is the fingerprint of its public key (X25519, made from the secret in `identity.json`). In a first
  contact both consoles prove that they have the private key, and compute the key of their connection from it. Knowing a party code or
  an id is not enough to pose as somebody else.
- **Messages:** sizes, depth and the work for one message are limited. Party messages are rebuilt from known, checked fields; nothing else
  reaches the game.
- **Heroes:** only the host of your current mission can write, and only the hero you play. Its saves are compared with yours: another
  hero, another format, a lower level, less story, missing parts or an empty inventory are refused.
- **Backups:** `characters/<hero>.backup-0` to `-9`, at most one in 30 minutes, made before a mission with others.
- **Not covered:** a host decides what happens in its game, so it can cheat with loot. The network code of the game itself receives the packets
  of players in the party directly; mcd2-server limits their number and size, not their content.

## Updates

At its start, and every six hours, the payload asks GitHub for the newest release. If there is one, it waits until the game has
been closed for three minutes, downloads it and hands it to the payload loader (port 9021). The new payload then replaces the old
one, as when you load it by hand. If anything goes wrong, the old one keeps running.

The new version is also kept in `/data/mcd2-server` (`update.elf` and `update.note`). If you load an older file later, for example
from a payload manager, it starts the kept version right away, also without Internet. And an older file does not replace a newer
payload that is already running. To go back to an older version on purpose, set `update=false`. Files before 0.9.10 do not know this;
they replace whatever runs and then update themselves.

Every release carries a file `mcd2-server.update` with the version, size and hash of the payload, signed with a key that is on no
server. The payload only installs a newer version with a valid signature, so neither GitHub nor our server can slip it another
file. Versions before 0.9.9 cannot do this.

## Settings

`/data/mcd2-server/server.conf`, one `name=value` per line. Without the file the built-in values apply. With a file, **only** what it
contains applies, except for `tracker`. So start from [`server.conf.example`](../server.conf.example).

| Name | Built in | Meaning |
| --- | --- | --- |
| `bind` | `0.0.0.0` | Address to listen on. Other consoles need `0.0.0.0`. |
| `port` | `8092` | TCP port; the three after it are for UDP. |
| `patch` | `true` | Prepare the game. |
| `host_patches` | `true` | Allow this console to host. |
| `update` | `true` | `true` or `false`. Installs new releases by itself, see [updates](#updates). |
| `port_map` | `auto` | `auto`, the router's address, or leave it out. |
| `tracker` | `md2.ps5.pw` | One or more servers, separated by commas, tried in this order. The live community server also applies when the line is missing. Empty (`tracker=`): no server, so neither party codes nor matchmaking. |
| `mode` | `lan` | `offline`: for playing alone with offline heroes. See below. |
| `data_dir` | `/data/mcd2-server` | Where heroes and the identity of this console are. |
| `advertise` | | LAN address of this console; only for fixed pairs. |
| `peer` | | Fixed pair without a tracker: `ID,https://ADDRESS:PORT,KEY`, or `ID,guest,KEY` for a guest without a fixed address. `KEY` is 64 hexadecimal digits, the same on both consoles. `ID` is the `id` in the other console's `identity.json`. |
| `dial` | `false` | This console only connects to others; for a fixed pair over the Internet. |

### Offline mode

For playing alone with offline heroes, without any of our online parts. The payload blocks the game's outgoing connections that we know of. This
is the whole `server.conf`:

```
bind=127.0.0.1
patch=true
host_patches=false
mode=offline
```

Never publish `identity.json` or a `server.conf` with keys.

## Output

A loader on port 9021 usually returns what the payload prints, as long as the connection stays open:

```sh
nc PS5_ADDRESS 9021 < mcd2-server.elf
```

It contains no codes or keys, but it can contain addresses and ids. Remove them before you post it.
