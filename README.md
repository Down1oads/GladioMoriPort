# Gladio Mori Demo - browser port

Unofficial WebGL port of the **Gladio Mori Demo**, ported by **Down1oads**. Game, art and sound belong to their original authors.

**Play:** https://down1oads.github.io/GladioMoriPort/ (about 620 MB download on first visit, then cached by the browser).

## What works
Local play (PLAY -> LOCAL) on all three demo arenas, tutorial, options, replays (save, list, play back), fullscreen on click, sound,
and **online multiplayer**: PLAY -> MULTIPLAYER -> HOST gives a 6-character room code; friends press ENTER CODE and type it.

## How online play works (no game server)
One player's browser is the host and runs the match (the game's own host mode); the others connect to it directly over WebRTC.
* **Finding each other:** the first handshake goes through the free public service [ntfy.sh](https://ntfy.sh), encrypted with a key derived
  from the room code and published under a hashed channel name. After that, game traffic flows directly between the browsers.
* **If the host closes the tab, everyone is disconnected.** The host needs a reasonably fast computer.
* **Players can see each other's IP address** (that is how WebRTC works). The room code is the only secret; do not reuse it.
* Strict networks can block peer-to-peer connections (only STUN is used, no relay). An optional WSS relay is supported:
  `relay-config.json` or `?relay=wss://...` (see `relay/` in the source repository).
* Voice chat and Steam features are not available.

## Notes
* Built with Unity 6000.2.8f1 (WebGL, IL2CPP) from a project recovered with AssetRipper.
* The game data is stored in parts below 100 MB (GitHub's file limit) and reassembled by the page before starting.
* The Dungeon's original baked lighting could not be recovered; it uses an approximation.
