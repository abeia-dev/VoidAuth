# Third-party components and licenses

VoidAuth is licensed under **GPL-3.0-only**; see [LICENSE](LICENSE).

The combined Bukkit artifact includes PacketEvents under GPL-3.0-only. The OpeNLogin-derived portions remain under the MIT License, preserved in [licenses/openlogin-MIT.txt](licenses/openlogin-MIT.txt). Proprietary nLogin code is not included.

## Bundled libraries

| Component | Version | License | Source |
|---|---|---|---|
| PacketEvents | 2.14.0 | GPL-3.0-only | https://github.com/retrooper/packetevents |
| Bouncy Castle | 1.87 | MIT | https://github.com/bcgit/bc-java |
| HikariCP | 7.1.0 | Apache-2.0 | https://github.com/brettwooldridge/HikariCP |
| Jackson Databind / YAML | 2.22.4 | Apache-2.0 | https://github.com/FasterXML/jackson |
| ZXing core | 3.5.4 | Apache-2.0 | https://github.com/zxing/zxing |
| SQLite JDBC | 3.54.1.0 | Apache-2.0 | https://github.com/xerial/sqlite-jdbc |
| H2 Database | 2.5.252 | MPL-2.0 or EPL-1.0 | https://github.com/h2database/h2database |
| MySQL Connector/J | 26.10.0 | GPL-2.0 with FOSS exception | https://github.com/mysql/mysql-connector-j |
| Log4j Core | 2.26.0 | Apache-2.0 | https://github.com/apache/logging-log4j2 |
| protobuf-java | 4.36.1 | BSD-3-Clause | https://github.com/protocolbuffers/protobuf |
| SnakeYAML | 2.5 | Apache-2.0 | https://bitbucket.org/snakeyaml/snakeyaml |
| Jackson Core / Annotations | 2.22.4 / 2.22 | Apache-2.0 | https://github.com/FasterXML/jackson |
| OpeNLogin | develop | MIT | https://github.com/nickuc-com/OpeNLogin |

## Platform dependencies

| Component | License | Source |
|---|---|---|
| Paper API | GPL-3.0 | https://github.com/PaperMC/Paper |
| Fabric Loader / Fabric API | Apache-2.0 | https://github.com/FabricMC/fabric-loader and https://github.com/FabricMC/fabric |
| Velocity | GPL-3.0 | https://github.com/PaperMC/Velocity |

## Test-only dependencies

| Component | License | Source |
|---|---|---|
| JUnit Jupiter | EPL-2.0 | https://github.com/junit-team/junit5 |
| ZXing javase | Apache-2.0 | https://github.com/zxing/zxing |
| H2 Database | MPL-2.0 or EPL-1.0 | https://github.com/h2database/h2database |
| SQLite JDBC | Apache-2.0 | https://github.com/xerial/sqlite-jdbc |

## Notices

- PacketEvents and Paper have GPL distribution implications. Source availability for this repository is provided through this public repository; the GPL text is in [LICENSE](LICENSE).
- HikariCP, Jackson, SnakeYAML, ZXing, Log4j Core and SQLite JDBC use the Apache License 2.0 in [licenses/apache-2.0.txt](licenses/apache-2.0.txt).
- Bouncy Castle retains its upstream copyright and MIT license in [licenses/bouncycastle-MIT.txt](licenses/bouncycastle-MIT.txt).
- protobuf-java retains its BSD 3-Clause license in [licenses/protobuf-BSD-3.txt](licenses/protobuf-BSD-3.txt).
- H2 Database's MPL-2.0 text is in [licenses/h2-MPL-2.0.txt](licenses/h2-MPL-2.0.txt).
- MySQL Connector/J retains its GPL-2.0 license and FOSS exception in [licenses/mysql-connector-GPL-2.0-FOSS-exception.txt](licenses/mysql-connector-GPL-2.0-FOSS-exception.txt).
- OpeNLogin-derived portions retain their upstream MIT notice in [licenses/openlogin-MIT.txt](licenses/openlogin-MIT.txt).
- The license texts from `licenses/` are packaged in `META-INF/licenses/` in the Bukkit, Fabric and Velocity JARs; `THIRD_PARTY.md` is packaged as `META-INF/THIRD_PARTY.md`.
- No proprietary nLogin code, decompiled output or account data is distributed.
