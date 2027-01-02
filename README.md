# mcd2-multiplayer

**The Minecraft Dungeons II community multiplayer server for PS5.**

Play Minecraft Dungeons II online on a jailbroken PS5: with friends by party code, or with strangers through matchmaking, up to four
players. It works without the official servers.

> Unofficial project, not made or supported by Mojang, Microsoft or Sony. You need your own copy of the game. Use it at your own risk.

## What you need

- A jailbroken PS5 with a payload loader (port 9021)
- Minecraft Dungeons II (`PPSA16064`), version **01.100.100**

**You do not need** a PSN account, PlayStation Plus or a Microsoft account, and you **do not have to fake-activate** your PS5 account.

Tested on firmware **5.50** and **13.60**. Others may work; please tell us.

## Start

**The easy way: the launcher**

1. **Install** the [Minecraft Dungeons II Online Launcher](https://github.com/bizkut/mcd2-launcher#install), from there or from ProsperoStore.
2. **Jailbreak** your PS5 as usual.
3. **Open the launcher** on the home screen. It starts mcd2-server and then the game.
4. Wait at the title screen for the message **"The game is ready"**. It takes about half a minute.
5. Create your online hero as described below.

From then on, always start the game with the launcher.

**Or by hand**

1. **Download** `mcd2-server.elf` from the [latest release](https://github.com/bizkut/mcd2-multiplayer/releases/latest).
2. **Jailbreak** your PS5 as usual.
3. **Load** `mcd2-server.elf` the way you load other payloads. A message says that mcd2-server is running.
4. **Start the game** and continue with step 4 above.

You load the payload once after each restart of the PS5. It waits in the background and gets the game ready each time you start it.

**With Payload Manager (pldmgr)**

1. In Payload Manager open **Settings**, **Manage Sources**, **Add Source**.
2. Enter this address and press **Add**:
   `https://github.com/bizkut/mcd2-multiplayer/releases/latest/download/payloads.json`
3. Install **mcd2-server** from the list. Add it to **Autoload** if you want it after every restart.
4. **Load** it, then continue with step 4 of "by hand".

The payload already knows the live community server **md2.ps5.pw**, so there is nothing to set up.

## Create an online hero

You need an **online hero** to play with others. Offline heroes cannot be used online, and the game cannot convert them.

1. At the title screen, after "The game is ready", press any button.
2. The game signs in and says that **linking the account was successful**. Choose **Continue**. This is only your own console answering; no
   Microsoft account is needed or created.
3. In the game mode selection choose **Play Online**.
4. Create a new hero, pick a look, and confirm.
5. You are in camp. Your party code is shown in the game, and you can start a mission, alone or with friends.

Next time the hero is there again: choose **Play Online** and select it. You can have several online heroes.

## Play together

**With friends**

1. One of you reads out the **party code** shown in the game.
2. The others enter it.
3. The one with the code starts a mission.

You do not need the same version of mcd2-server. The payload tells you if an update is really needed.

Nobody can join without the code, whatever the party settings in the game say.

**With strangers**

Start the matchmaking in the game. It looks for a group for about two minutes. If nobody is there, it starts a game for you that others can
join. See who is playing right now at [md2.ps5.pw](https://md2.ps5.pw).

**With different levels**

You can play together at any level. The game brings everybody closer to the average of the group: a stronger hero stays a bit stronger, a
weaker one a bit weaker. Story tasks count for a player only if the host is at the same point, so let the one who is **less far in the
story** host. In matchmaking this is chosen for you when possible.

**When the host leaves**

Everybody else goes back to camp with their progress. One of them becomes the new host, and the next mission starts by itself.

## Your heroes

- Online heroes are saved on your own PS5, in the folder `/data/mcd2-server`. **Copy this folder now and then** as a backup.
- The game saves about once a minute.
- Your offline heroes are not touched. Online and offline heroes are separate.
- While you play with others, the **host's console** sends your progress back to you. Your PS5 refuses a save that would clearly damage
  your hero. A dishonest host can still cheat, for example remove items, so **play with people you trust** if a hero matters to you.

**Go back to an older save**

Your PS5 keeps the last ten versions of each hero from before you played with others.

1. Close the game.
2. With FTP, open `/data/mcd2-server/characters`. Choose a file with `.backup-` in its name by its date.
3. Copy it to `/data/mcd2-server` and name it `restore.json`.
4. Load the payload again. A message confirms that the hero was restored.

## If something does not work

| Problem | What to do |
| --- | --- |
| No message after loading the payload | Load it again. On a PS5 that was just jailbroken, wait a few seconds first. |
| "The game is ready" never appears | Check that the game has version 01.100.100. Close the game completely and start it again. If it still does not appear, tell us your firmware. |
| "The game could not be made ready" | Close the game completely and start it again. |
| "No open party has this code" | Check the code. Your friend must be online in the game. |
| A friend cannot join | Try again, or let the friend host instead. Turning on UPnP or NAT-PMP in your router can help. |
| Matchmaking finds nobody although others search | On a phone hotspot you only find players with a normal home connection. Use a party code instead. |
| Error 0063 in the game | Load the payload again, and check the network connection of the PS5. |
| "server.conf has an error" | Delete `/data/mcd2-server/server.conf`. |

Still stuck? Open an [issue](https://github.com/bizkut/mcd2-multiplayer/issues) with your firmware and what you see on the screen.

## Good to know

- **Privacy:** players in the same game can see each other's internet address, as in many games without a central server. This includes
  strangers from matchmaking. If you do not want that, play only with friends.
- **Official servers:** the payload sends the game's online requests to your own console instead. Keep blocking the official servers as you do now.
- **Updates:** the payload installs new versions from GitHub by itself while the game is closed, and keeps the
  newest one on your PS5. It does not matter if the file you load is older. To switch updates off, see the [settings](docs/technical.md#settings).
- **Playing alone** works even when our server is down.

## Use another server

You do not need this to play: the live community server **md2.ps5.pw** is built in.

If you do not want to use md2.ps5.pw, **you have to host your own server**. It is free for small groups:

1. Set it up with the guide of [mcd2-directory](https://github.com/bizkut/mcd2-directory).
2. Copy [`server.conf.example`](server.conf.example) to your PS5 as `/data/mcd2-server/server.conf`.
3. In this file, replace `md2.ps5.pw` in the line `tracker=` with the address of your server.
4. Load the payload again.

Everyone you want to play with must use the same server. The [other settings](docs/technical.md#settings) are in the same file.

## More

- [How it works, connections and settings](docs/technical.md)
- [Build it yourself](docs/building.md)

The source code is under the [MIT license](LICENSE). The finished `.elf` file is under the GPLv3; see [third-party code](THIRD_PARTY.md).
