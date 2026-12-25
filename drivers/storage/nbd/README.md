# drivers/storage/nbd — network block devices

`/dev/nbd<N>` is a disk that a program serves at the other end of a socket: an
`nbd-server` on another machine, or `qemu-nbd` on this one, which gives access
to disk images of any format that way. A user program connects, agrees with the
server on what is served, and hands the socket to the kernel; the driver then
sends every read and write over it.

| File | What |
| ---- | ---- |
| `proto.rs` | Requests, replies, the flags of a server |
| `wait.rs` | Waiting for a change of state |
| `queue.rs` | Connections and commands: failover, timeouts, reconnection |
| `device.rs` | Devices, their set-up, the tasks of a connection, the ioctls |
| `disk.rs` | The disk that the block layer sees |
| `node.rs` | `/dev/nbd<N>` |
| `genl.rs` | The generic netlink family `nbd` |
| `attrs.rs` | sysfs and debugfs |
| `tests.rs` | A server in the kernel, and the driver against it |

Derived from Linux v6.8 `drivers/block/nbd.c`; each file names its sources.

- Spec: [`../specification/spec.md`](../specification/spec.md)
