# Changelog

## 0.1.0 (2026-12-14)

First public release. Changes since the first, unpublished version:

- The essential rules are now ready-made rules: ordinary rules that can be moved, renamed, turned off and deleted. A new installation has only Admin access and SSH rescue, and Rules offers to add the others; **Restore ready-made rules** brings back what is missing. Saved rules and configuration files in the old format (version 1) are converted, and give the same nftables rules.
- Admin access and SSH rescue can both be off: Analysis warns before the trial instead, also when your own connection would not get in again.
- Every rule, also old and ready-made ones, can have tags of its own that divide its packets: by protocol, port or device, with suggestions from what the rule caught. They come before the general tags; the same name can be used under different rules.
- Names of devices: reverse DNS (can be turned off) and names of your own in Settings, Names, or from a packet with **Name a device**. Monitor shows them instead of addresses, and filters by them: `ip.host`, `ip.src_host`, `ip.dst_host`, `name:`.
- Tags name logged packets by port, address or protocol, without any rule; filter `tag == …`, a view by tag, panels that open one inside the other. There are none at the start.
- Only ports of standard protocols have a name; apps and products are left to tags.
- Every rule opens: its tags, devices and packets, and its counter.
- Counters can be reset, all or one rule, and say since when they count.
- Settings replaces Setup: network, tags, length of a trial, idle time, size and pace of the log, appearance, configuration file.
- New layout with a side menu, one direction at a time in Rules, essential rules in one line that opens, compact density.
- The network waits until the rules are loaded; the page and `systemctl status` say how the last start went.
- The daemon keeps two capabilities instead of five, and gains a system call filter.
- libnftables, netlink and the C library replace external commands.
- Essential rules can be edited, always stay first, and Admin access and SSH rescue cannot both be off.
- Filter in the style of Wireshark, grouping of repeats, log clearing, code of each rule.
- Slow searches are stopped and never delay the firewall; fewer writes for SD cards.
- If the saved rules cannot be loaded at boot, the essential ones are loaded instead.
