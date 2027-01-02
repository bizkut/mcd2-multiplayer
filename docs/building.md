# Build

You need:

- the [PS5 payload SDK](https://github.com/ps5-payload-dev/sdk), by default in `/opt/ps5-payload-sdk`
- LLVM with `clang` and `ld.lld`
- Python 3.13 or later

```sh
make release            # dist/mcd2-server.elf, for the PS5
make host               # the same server for this computer
make check              # tests without a console or the game
```

If the tools are elsewhere, add `PS5_SDK=/path/to/sdk`, `LLVM_CONFIG=/path/to/llvm-config` or `STUB_LD=/path/to/ld.lld`.

The tests shorten long waits. On a slow computer use `make check TEST_HANDSHAKE_MS=800`. Some need two local network addresses and are
skipped without them.

`make host-patch-check RAW_IMAGE=FILE` and `test/patcher_test.c` compare the patches with a memory image of the game. It is not
included, and we cannot give it to you.

| Folder | Content |
| --- | --- |
| `src` | The payload |
| `test` | Tests |
| `tools` | Helper for the build |
| `vendor` | Third-party code, see [THIRD_PARTY.md](../THIRD_PARTY.md) |

## Release

1. Raise `MCD_VERSION` in `src/mcd.h` and commit. This never forces anybody to update.
   Raise `MCD_PROTOCOL` only for a change that old versions cannot play with, or for a serious security hole: consoles with different
   numbers do not connect, and ask for an update. New fields in messages are no reason, because unknown ones are ignored.
2. Push a tag with the same number: `git tag v0.9.0 && git push origin v0.9.0`.
3. GitHub runs the tests, builds `mcd2-server.elf` and drafts a release. Download the file and try it on a PS5.
4. Sign it with `tools/sign_release.sh 0.9.0 mcd2-server.elf`, otherwise no console installs it as an update. This also adds the list for Payload Manager. Then publish the draft.
