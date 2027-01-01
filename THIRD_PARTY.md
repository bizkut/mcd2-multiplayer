# Third-party code

| Part | Where | License |
| --- | --- | --- |
| [Mbed TLS](https://github.com/Mbed-TLS/mbedtls) 3.6.8 | `vendor/mbedtls` | Apache-2.0 or GPL-2.0-or-later, used here under Apache-2.0 |
| [cJSON](https://github.com/DaveGamble/cJSON) | `vendor/cjson` | MIT |
| [KCP](https://github.com/skywind3000/kcp) | `vendor/kcp` | MIT |
| [PS5 payload SDK](https://github.com/ps5-payload-dev/sdk) | not included; needed for the build | GPL-3.0-or-later |

The source code of this project is under the [MIT license](LICENSE). A finished `mcd2-server.elf` contains
start-up code and parts of the library of the PS5 payload SDK. Therefore the finished file as a whole is under the
[GNU General Public License, version 3](https://www.gnu.org/licenses/gpl-3.0.html) or later. Who passes it on must also offer the
source code it was built from. Each release names its commit.
