# SSPanel subscription fixtures

These snapshots come exclusively from the in-memory SQLite suite in
`tests/Integration/Services/Subscribe/VlessSubscriptionTest.php`. The user,
addresses and credentials are synthetic. The mock REALITY server key consists
of 32 bytes of 0x11. Never use these values in production.

Without environment variables, the controller tests replay eight API responses
and build three Xray profiles. To refresh, run the PHP suite with
`VLESS_CONTRACT_DIR` set to an empty absolute directory. Copy the eight root
JSON files and `profiles/xray-*.json` here, formatting with two-space indentation.
Never copy a live panel response or a personal configuration.

Set the same variable in Go to use the test export, including full Mihomo
and sing-box profiles. Optional native binaries use `VLESS_MIHOMO_BIN` and
`VLESS_SINGBOX_BIN`. An offline Mihomo check also needs `VLESS_MIHOMO_GEODATA`
pointing to a directory with Country.mmdb, geosite.dat and geoip.dat.
