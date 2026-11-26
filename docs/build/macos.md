SPDX-License-Identifier: GPL-3.0-only
SPDX-FileCopyrightText: Copyright 2020 n2n contributors
SPDX-FileCopyrightText: Copyright Hamish Coleman

# Build and run on macOS

With the Xcode Command Line Tools and Homebrew installed, build from the
source checkout.

```sh
brew install automake
./autogen.sh
./configure
make -j4
make test.builtin test.units
```

The edge uses macOS's built-in fake Ethernet interfaces (`feth`). It reads
Ethernet frames with BPF and writes them through a raw network driver socket.
Start the edge with administrator privileges so it can create the interfaces
and open those descriptors. The edge can then drop privileges according to
its daemon configuration. A separate process removes the pair when the edge
exits. The supernode does not use a virtual Ethernet interface.

With an [edge configuration](../quick_start/Config.md) for the
`myfirstnetwork` session, start the edge in the foreground.

```sh
sudo ./apps/n3n-edge start myfirstnetwork
```

The startup log shows the host interface and its peer. The host interface
carries the overlay IP address. Leave `tuntap.name` unset to allocate a free
interface automatically, or set it to an unused name such as `feth10`.
Use a network client on another edge in the same community to test the link.
An existing supernode and peers can use their usual n3n configurations.
