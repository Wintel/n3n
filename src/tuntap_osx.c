/**
 * SPDX-FileCopyrightText: 2007-22 - ntop.org and contributors
 * SPDX-FileCopyrightText: Copyright Hamish Coleman
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not see see <http://www.gnu.org/licenses/>
 *
 */

#ifdef __APPLE__

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/bpf.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/ndrv.h>
#include <signal.h>
#include <spawn.h>
#include <stddef.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <n3n/logging.h>
#include "n2n.h"

extern char **environ;

struct macos_tap {
    int tx_fd;
    int cleanup_fd;
    pid_t cleanup_pid;
    size_t buffer_size;
    size_t offset;
    size_t end;
    unsigned char *buffer;
};

static int ifconfig (char *const args[]) {
    pid_t pid;
    int status;
    int error = posix_spawn(&pid, "/sbin/ifconfig", NULL, NULL, args, environ);

    if(error) {
        errno = error;
        return -1;
    }

    pid_t result;
    do {
        result = waitpid(pid, &status, 0);
    } while(result < 0 && errno == EINTR);

    if(result < 0)
        return -1;
    if(!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        errno = EIO;
        return -1;
    }
    return 0;
}

static void destroy_interface (int fd, struct ifreq *ifr) {
    if(ifr->ifr_name[0])
        ioctl(fd, SIOCIFDESTROY, ifr);
}

static int start_cleanup (struct macos_tap *tap, int control_fd,
                          struct ifreq *host, struct ifreq *peer) {
    int lifetime[2];
    if(socketpair(AF_UNIX, SOCK_STREAM, 0, lifetime) < 0)
        return -1;

    int max_fd = getdtablesize();
    pid_t pid = -1;
    if(fcntl(lifetime[0], F_SETFD, FD_CLOEXEC) == 0)
        pid = fork();

    if(pid == 0) {
        // Retain only the descriptors needed to remove this pair after the
        // edge drops privileges. EOF also triggers cleanup after a crash.
        signal(SIGINT, SIG_IGN);
        signal(SIGTERM, SIG_IGN);
        signal(SIGHUP, SIG_IGN);
        signal(SIGQUIT, SIG_IGN);
        for(int fd = 0; fd < max_fd; fd++) {
            if(fd != lifetime[1] && fd != control_fd)
                close(fd);
        }

        char byte;
        ssize_t result;
        do {
            result = read(lifetime[1], &byte, sizeof(byte));
        } while(result < 0 && errno == EINTR);
        destroy_interface(control_fd, peer);
        destroy_interface(control_fd, host);
        _exit(0);
    }

    int error = errno;
    close(lifetime[1]);
    if(pid < 0) {
        close(lifetime[0]);
        errno = error;
        return -1;
    }

    tap->cleanup_fd = lifetime[0];
    tap->cleanup_pid = pid;
    return 0;
}

static int read_interface_addresses (tuntap_dev *device) {
    struct ifaddrs *interfaces;
    bool found_mac = false;
    if(getifaddrs(&interfaces) < 0)
        return -1;

    device->ip_addr = INADDR_ANY;
    for(struct ifaddrs *it = interfaces; it; it = it->ifa_next) {
        if(!it->ifa_addr || strcmp(it->ifa_name, device->dev_name))
            continue;
        if(it->ifa_addr->sa_family == AF_INET) {
            device->ip_addr = ((struct sockaddr_in *)it->ifa_addr)->sin_addr.s_addr;
        } else if(it->ifa_addr->sa_family == AF_LINK) {
            struct sockaddr_dl *link = (struct sockaddr_dl *)it->ifa_addr;
            if(link->sdl_alen == sizeof(device->mac_addr)) {
                memcpy(device->mac_addr, LLADDR(link), sizeof(device->mac_addr));
                found_mac = true;
            }
        }
    }

    freeifaddrs(interfaces);
    if(!found_mac) {
        errno = ENODEV;
        return -1;
    }
    return 0;
}

static int open_bpf (struct macos_tap *tap, struct ifreq *peer) {
    int fd = -1;
    for(unsigned int i = 0; ; i++) {
        char path[32];
        snprintf(path, sizeof(path), "/dev/bpf%u", i);
        fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if(fd >= 0 || errno != EBUSY)
            break;
    }
    if(fd < 0)
        return -1;

    unsigned int buffer_size = 32768;
    unsigned int immediate = 1;
    unsigned int see_sent = 0;
    if(ioctl(fd, BIOCSBLEN, &buffer_size) < 0
       || ioctl(fd, BIOCSETIF, peer) < 0
       || ioctl(fd, BIOCIMMEDIATE, &immediate) < 0
       || ioctl(fd, BIOCSSEESENT, &see_sent) < 0
       || ioctl(fd, BIOCPROMISC) < 0) {
        int error = errno;
        close(fd);
        errno = error;
        return -1;
    }

    tap->buffer = malloc(buffer_size);
    if(!tap->buffer) {
        close(fd);
        errno = ENOMEM;
        return -1;
    }
    tap->buffer_size = buffer_size;
    return fd;
}

int tuntap_open (tuntap_dev *device, char *dev, uint8_t address_mode,
                 struct n2n_ip_subnet v4subnet, const char *device_mac,
                 int mtu, int ignored) {
    *device = (tuntap_dev){.fd = -1};

    // Darwin's interface cloner accepts "feth" to allocate a free unit.
    const char *name = "feth";
    if(dev && dev[0]) {
        if(strlen(dev) >= IFNAMSIZ || strncmp(dev, "feth", 4)
           || dev[4 + strspn(dev + 4, "0123456789")]) {
            traceEvent(TRACE_ERROR, "macOS TAP name must be feth or feth followed by a unit number");
            errno = EINVAL;
            return -1;
        }
        name = dev;
    }

    struct macos_tap *tap = calloc(1, sizeof(*tap));
    if(!tap)
        return -1;

    device->macos = tap;
    tap->tx_fd = -1;
    tap->cleanup_fd = -1;

    struct ifreq host = {0};
    struct ifreq peer = {0};
    strlcpy(host.ifr_name, name, sizeof(host.ifr_name));
    strlcpy(peer.ifr_name, "feth", sizeof(peer.ifr_name));

    const char *operation = "open interface control socket";
    int control_fd = socket(AF_INET, SOCK_DGRAM, 0);
    bool host_created = false;
    bool peer_created = false;
    if(control_fd < 0 || fcntl(control_fd, F_SETFD, FD_CLOEXEC) < 0)
        goto fail;

    operation = "create host feth interface";
    if(ioctl(control_fd, SIOCIFCREATE, &host) < 0)
        goto fail;
    host_created = true;
    operation = "create peer feth interface";
    if(ioctl(control_fd, SIOCIFCREATE, &peer) < 0)
        goto fail;
    peer_created = true;

    operation = "pair feth interfaces";
    if(ifconfig((char *[]){"ifconfig", host.ifr_name, "peer", peer.ifr_name, NULL}) < 0)
        goto fail;

    char mtu_value[16];
    snprintf(mtu_value, sizeof(mtu_value), "%d", mtu);
    operation = "configure peer feth interface";
    if(ifconfig((char *[]){"ifconfig", peer.ifr_name, "mtu", mtu_value, "up", NULL}) < 0)
        goto fail;
    operation = "configure host feth interface";
    if(device_mac && device_mac[0]
       && ifconfig((char *[]){"ifconfig", host.ifr_name, "lladdr", (char *)device_mac, NULL}) < 0)
        goto fail;
    if(address_mode == TUNTAP_IP_MODE_DHCP) {
        if(ifconfig((char *[]){"ifconfig", host.ifr_name, "mtu", mtu_value, "up", NULL}) < 0)
            goto fail;
    } else {
        char address[INET_ADDRSTRLEN];
        char mask[INET_ADDRSTRLEN];
        struct in_addr ip = {.s_addr = v4subnet.net_addr};
        struct in_addr netmask = {.s_addr = htonl(bitlen2mask(v4subnet.net_bitlen))};
        if(!inet_ntop(AF_INET, &ip, address, sizeof(address))
           || !inet_ntop(AF_INET, &netmask, mask, sizeof(mask))
           || ifconfig((char *[]){"ifconfig", host.ifr_name, "inet", address,
                                 "netmask", mask, "mtu", mtu_value, "up", NULL}) < 0)
            goto fail;
    }

    operation = "open BPF capture on feth peer";
    device->fd = open_bpf(tap, &peer);
    if(device->fd < 0)
        goto fail;
    if(device->fd >= FD_SETSIZE) {
        errno = EMFILE;
        goto fail;
    }

    operation = "open raw Ethernet socket on feth peer";
    struct sockaddr_ndrv tx_addr = {.snd_len = sizeof(tx_addr), .snd_family = AF_NDRV};
    strlcpy((char *)tx_addr.snd_name, peer.ifr_name, sizeof(tx_addr.snd_name));
    tap->tx_fd = socket(AF_NDRV, SOCK_RAW, NDRVPROTO_NDRV);
    if(tap->tx_fd < 0 || fcntl(tap->tx_fd, F_SETFD, FD_CLOEXEC) < 0
       || fcntl(tap->tx_fd, F_SETFL, O_NONBLOCK) < 0
       || bind(tap->tx_fd, (struct sockaddr *)&tx_addr, sizeof(tx_addr)) < 0
       || connect(tap->tx_fd, (struct sockaddr *)&tx_addr, sizeof(tx_addr)) < 0)
        goto fail;

    strlcpy(device->dev_name, host.ifr_name, sizeof(device->dev_name));
    device->mtu = mtu;
    operation = "read host feth addresses";
    if(read_interface_addresses(device) < 0)
        goto fail;

    operation = "start feth cleanup process";
    if(start_cleanup(tap, control_fd, &host, &peer) < 0)
        goto fail;
    close(control_fd);

    traceEvent(TRACE_NORMAL, "opened macOS Ethernet interface %s (peer %s)",
               host.ifr_name, peer.ifr_name);
    return device->fd;

fail: {
        int error = errno;
        traceEvent(TRACE_ERROR, "cannot %s: %s", operation, strerror(error));
        tuntap_close(device);
        if(peer_created)
            destroy_interface(control_fd, &peer);
        if(host_created)
            destroy_interface(control_fd, &host);
        if(control_fd >= 0)
            close(control_fd);
        errno = error;
        return -1;
    }
}

bool tuntap_has_pending (const tuntap_dev *device) {
    return device->macos && device->macos->offset < device->macos->end;
}

int tuntap_read (tuntap_dev *device, unsigned char *buf, int len) {
    struct macos_tap *tap = device->macos;
    if(!tap)
        return read(device->fd, buf, len);

    if(!tuntap_has_pending(device)) {
        ssize_t count = read(device->fd, tap->buffer, tap->buffer_size);
        if(count <= 0)
            return count;
        tap->offset = 0;
        tap->end = count;
    }

    // A single BPF read can contain multiple aligned records. Keep the
    // remainder so the main loop can process it even if BPF is now idle.
    while(tuntap_has_pending(device)) {
        const unsigned char *record = tap->buffer + tap->offset;
        size_t available = tap->end - tap->offset;
        struct bpf_hdr header;
        size_t header_fields = offsetof(struct bpf_hdr, bh_hdrlen) + sizeof(header.bh_hdrlen);
        if(available < header_fields)
            break;

        memcpy(&header, record, header_fields);
        if(header.bh_hdrlen < header_fields || header.bh_hdrlen > available
           || header.bh_caplen > available - header.bh_hdrlen)
            break;

        size_t next = BPF_WORDALIGN((size_t)header.bh_hdrlen + header.bh_caplen);
        tap->offset += next < available ? next : available;
        if(header.bh_caplen != header.bh_datalen || header.bh_caplen < ETHER_HDR_LEN
           || header.bh_caplen > (unsigned int)len)
            continue;

        memcpy(buf, record + header.bh_hdrlen, header.bh_caplen);
        return header.bh_caplen;
    }

    tap->offset = tap->end;
    errno = EAGAIN;
    return -1;
}

int tuntap_write (tuntap_dev *device, unsigned char *buf, int len) {
    return write(device->macos ? device->macos->tx_fd : device->fd, buf, len);
}

void tuntap_close (tuntap_dev *device) {
    if(device->fd >= 0) {
        close(device->fd);
        device->fd = -1;
    }

    struct macos_tap *tap = device->macos;
    if(!tap)
        return;

    if(tap->tx_fd >= 0)
        close(tap->tx_fd);

    if(tap->cleanup_fd >= 0) {
        shutdown(tap->cleanup_fd, SHUT_WR);
        // Wait for cleanup even if daemonization changed the worker's parent.
        char byte;
        while(read(tap->cleanup_fd, &byte, sizeof(byte)) < 0 && errno == EINTR) {
        }
        close(tap->cleanup_fd);
        while(waitpid(tap->cleanup_pid, NULL, 0) < 0 && errno == EINTR) {
        }
    }
    free(tap->buffer);
    free(tap);
    device->macos = NULL;
}

void tuntap_get_address (tuntap_dev *device) {
    read_interface_addresses(device);
}

#endif /* __APPLE__ */
