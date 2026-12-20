---
title: "18 Bytes to Spare - Smuggling Data in Ethernet Padding"
published: 2024-12-17T12:00:00-04:00
updated: 2026-12-12T18:00:00-04:00
categories:
  - tutorial
  - programming
tags:
  - network
  - protocol
  - linux
  - python
  - overview
summary: An Ethernet frame needs at least 46 bytes for its data field, but not every protocol uses all of those bytes. Why don't we find a better use for all of those wasted padding bytes and send some covert messages across the LAN?
description: We smuggle some data in the unused padding of Ethernet frames, piggyback riding the Address Resolution Protocol (ARP)
---

I was wondering whether you could smuggle data in the padding of Ethernet frames. 

An untagged Ethernet II frame has a minimum size of 64 bytes. The Ethernet header takes up 14 bytes and the frame check sequence takes another four. That leaves 46 bytes for the data field that must be filled. 

An IPv4 ARP message only needs 28 of those bytes, so Ethernet fills the remaining 18 bytes with padding.

<table class="protocol">
  <thead>
    <th class="table-header" colspan="4">Ethernet II Frame with ARP Message</th>
  </thead>
  <thead>
    <th>Ethernet header</th>
    <th>ARP message</th>
    <th class="stripes-bg">Ethernet padding</th>
    <th>FCS</th>
  </thead>
  <tr>
    <td>14 Bytes</td>
    <td>28 Bytes</td>
    <td class="stripes-bg">18 Bytes</td>
    <td>4 Bytes</td>
  </tr>
  </table>

What a waste. On this blog, we believe in recycling.



### Riding the Junk Train 

Can we put a short message into those 18 bytes and read them back out at the other end? Or will they get eaten somewhere along the line?

For my Python script I used Linux packet sockets and the Python 3 standard library. I ran it with sudo on both machines because opening a packet socket requires the `CAP_NET_RAW` capability. By default only the root user (UID 0) has it.

The basic setup works like this:

```python
#!/usr/bin/env python3
# must be run as root (or use setcap cap_net_raw=eip )
import socket

# create a raw ethernet socket
ETH_P_ALL = 3 # ETH_P_ALL - All packets
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))

# construct your ethernet frame here
frame = b"..."

# send your raw frame
s.send(frame)
```

For a more in-depth guide about constructing ARP messages and sending raw ethernet frames, check out my blog post [Fun with ARP - A Look at the Protocol](https://secoats.github.io/posts/arp_0_protocol.html).

I set up two Xubuntu VMs in VirtualBox, arp-alpha and arp-beta, and attached them to the same Internal Network. On arp-alpha, I typed "test" into my send prompt while arp-beta was listening.

![Smuggling a message from arp_alpha to arp_beta](/assets/img/arpchat_01_arpchat_send_alpha.png)

On arp-beta, the receiver printed "test". Wireshark decoded the frame as an ARP request, and the four bytes 74 65 73 74 appeared immediately after the ARP fields. So at least in a VirtualBox network, the padding remains unchanged and smuggling data in it is possible.

![arp_beta receives the smuggled message](/assets/img/arpchat_02_arpchat_receive_beta.png)

You can chat back and forth in both directions if you start separate terminals for sending and receiving. 

![Chatting with ARP](/assets/img/arpchat_04_back_and_forth.png)

This screenshot is from arp_beta. The left terminal is in sending mode, the right terminal in receiving mode. The messages from the 08-00-27-AA-AA-AA MAC address are from arp_alpha.

### Testing On The Wire

So it worked in VirtualBox. The next question was: Would the padding survive a trip over a physical Ethernet link, or would a network adapter or driver overwrite it with zeros? 

I connected a Raspberry Pi 5 to an old ThinkPad (running Ubuntu) with an Ethernet cable in order to find out. I manually set IP addresses and made sure the links were showing as UP when typing `ip addr` in a terminal.

![Making sure it also works outside of VirtualBox](/assets/img/arpchat_03_CENSORED_netbook_receive_from_pi_works.png)

The netbook displayed "hi there", and Wireshark showed the same eight bytes in the padding. I also verified that the message survived in the reverse direction, from the netbook to the Pi. So the process appears to work in real life too.

In case you are curious, here are the network adapters and drivers of both devices:

<table class="protocol">
  <thead>
    <th colspan="1">Machine</th>
    <th colspan="2">Ethernet adapter</th>
    <th colspan="1">Linux driver</th>
  </thead>
  <tr>
    <td colspan="1">ThinkPad (Ubuntu)</td>
    <td colspan="2">Intel Ethernet Connection (3) I218-LM (8086:15a2, rev. 03)</td>
    <td colspan="1">e1000e</td>
  </tr>
  <tr>
    <td colspan="1">Raspberry Pi 5</td>
    <td colspan="2">Cadence Gigabit Ethernet MAC (GEM), integrated into the RP1</td>
    <td colspan="1">macb</td>
  </tr>
  </table>


### How Much Text Really Fits into 18 Bytes?

My demo script used UTF-8 encoding. That's one byte per ASCII character. Other special characters can take more. For example, `é` takes two bytes.

Can we optimize this a little?

If we limit our ARP Chat to 26 lowercase letters, a space, and five punctuation marks (. , ? ! '), then it fits into an alphabet of 32 symbols. Each symbol then takes only five bits. With 144 bits to work with, that's room for 28 characters before accounting for any message-length information.

I made a quick custom text encoding for this:

```python
import codecs

ALPHABET = " abcdefghijklmnopqrstuvwxyz.,?!'"

def _string_to_indices(text: str) -> list[int]:
    indices = []
    for i, char in enumerate(text):
        index = ALPHABET.find(char)
        if index == -1:
            raise UnicodeEncodeError(
                "my5bit", text, i, i + 1, "character outside the alphabet"
            )
        indices.append(index)
    return indices

def _pack_5bit(values: list[int]) -> bytes:
    """Packs a list of 5-bit integers (0-31) into bytes (MSB-first)."""
    acc = 0
    for val in values:
        if not 0 <= val <= 31:
            raise ValueError(f"Value {val} does not fit in 5 bits")
        acc = (acc << 5) | val

    total_bits = len(values) * 5
    # Pad the remaining bits of the final byte with zeros on the right
    pad_bits = (8 - (total_bits % 8)) % 8
    acc <<= pad_bits

    byte_len = (total_bits + 7) // 8
    return acc.to_bytes(byte_len, byteorder="big")


def _unpack_5bit(data: bytes, count: int) -> list[int]:
    """Unpacks `count` 5-bit integers from bytes (MSB-first)."""
    acc = int.from_bytes(data, byteorder="big")
    total_bits = len(data) * 8

    values = []
    for i in range(count):
        shift = total_bits - (i + 1) * 5
        values.append((acc >> shift) & 0b11111)
    return values

def custom_encode(text: str, errors: str = "strict") -> tuple[bytes, int]:
    indices = _string_to_indices(text)
    encoded = _pack_5bit(indices)

    return encoded, len(text)

def custom_decode(data: bytes, errors: str = "strict") -> tuple[str, int]:
    total_chars = len(data) * 8 // 5
    indices = _unpack_5bit(data, total_chars)
    decoded = "".join(ALPHABET[index] for index in indices)
    decoded = decoded.rstrip(" ") # discard trailing spaces
    return decoded, len(data)

def search_custom_codec(encoding_name: str):
    if encoding_name == "my5bit":
        return codecs.CodecInfo(
            name="my5bit",
            encode=custom_encode,
            decode=custom_decode,
        )
    return None

# register the codec globally
codecs.register(search_custom_codec)

## howto: import this file and then...
# msg = "test input".encode("my5bit") # turn into 5bit encoded bytes
# text = msg.decode("my5bit") # turn bytes back into python str
```

Please be aware that this encoder discards trailing spaces.

That would carve out just enough space to send "meet me by the old oat mill." in one message.

Even with a smaller alphabet, 28 characters is a short message. Anything longer would have to span multiple frames, and the receiver would need to know how the pieces fit together. The above example would leave 4 bits for control, but I did not bother to design a proper protocol for this.


### Practical Considerations: Splitting, Timing and Encryption

An interesting follow-up test would be to see how the padding behaves when crossing network switches. I only tested this in a VirtualBox network and over a direct Ethernet link.

My demo also needed elevated privileges. On Linux, opening the packet socket requires `CAP_NET_RAW`. I ran the script with `sudo` on both machines. And I did not attempt to do the same thing on Windows or macOS.

If a covert actor were to use this communication channel for controlling another host on the LAN, then larger amounts of data would have to be split into multiple messages. Small command responses could be returned directly in the expected ARP reply, but large texts would need to be segmented and returned in the form of unprompted ARP request messages. 

Sudden bursts of ARP requests might look suspicious to an observer, so the communication tool might need to mimic natural ARP refresh behaviors and transmit the segments steadily over a longer time period. Another interesting research question would be how different operating systems and network stacks behave in this regard.

Adding encryption could keep the communications private. If a network capture includes Ethernet padding, then the non-zero bytes would still be visible though.
