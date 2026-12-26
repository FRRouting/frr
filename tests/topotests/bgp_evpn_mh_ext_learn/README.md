# EVPN external MAC learning topotest

Run this suite from `tests/topotests` after building and installing FRR with
`--enable-dev-build`, which the GitHub Actions topotest image already uses.

```sh
pytest bgp_evpn_mh_ext_learn
```

The topology loads FRR's `dplane_test_mac` module on its Linux routers. The
suite skips when FRR is built without development mode. The module supplies
controlled ASIC learn and age-out events, holds work before the kernel for the
race tests, and records the MAC updates delivered after kernel processing.
The suite uses real Zebra, BGP, and Linux bridge and VXLAN FDBs. It observes
Zebra dataplane updates. FPM wire encoding and session replay are part of
the downstream SONiC integration.

| Starting state and event order | Kernel and dataplane | Zebra and BGP |
| --- | --- | --- |
| External learning is off. The loaded provider reports a MAC learn. | The host MAC stays absent. | The host MAC stays absent. |
| Remote IMET route, then remove its all-zero VXLAN FDB entry. | Restore the flood entry. | Keep the remote VTEP. |
| A Type-5 route supplies a remote L3VNI router MAC. Delete its bridge FDB row while the route remains. | The row is absent while repair is held. Restore it after release in both learning modes. | Keep the Type-5 route and router MAC. Learn and advertise an unrelated kernel-only L2 host MAC only in kernel mode. |
| ASIC learn, duplicate learn, move, kernel delete, ASIC age-out. | Program the new port. The deliberate FDB delete removes the entry from Linux. | Keep the local MAC after the kernel delete. Withdraw it after the ASIC age-out. |
| BGP Type 2 install, then withdraw. | Add and remove the remote bridge and VXLAN entries. The provider observes the VTEP, VLAN, VNI and operations. | Install and withdraw the remote MAC. |
| Port down, sticky and dynamic learns, port up, bridge detach. | Install the sticky entry on port-up and remove it on detach. | Advertise the sticky MAC on port-up. Keep the other port's MAC on detach. |
| A port owns a MAC. Zebra sees the bridge deletion before the port detaches, or sees a direct old-to-new bridge master change. | The test holds the real kernel link change until the Zebra event has been checked. It then applies the link change and verifies the FDB entry is gone. | Flush the old port's MAC and withdraw its Type-2 route at the Zebra event. |
| VNI removed, ASIC learn, VNI restored. | Install the access-port MAC while the VNI is absent. | Advertise the MAC after the VNI returns via the provider's replay hook. |
| FRR restarts, ASIC state is replayed and BGP comes back up. | Rebuild local and remote forwarding entries. | Relearn the local MAC from the provider and the remote MAC from BGP. |
| The test provider holds a backlog of accepted ASIC learns before the kernel. Stop FRR while the hold is active. | The update is still held before shutdown. Final cleanup leaves no allocated dataplane contexts. | Zebra accepts the last learn, then reaches final shutdown. |
| ASIC learn or ES advertisement arrives first. Once both hold the MAC, age the ASIC source first or withdraw the peer first. | Clear the entry after the last source leaves. | Preserve the surviving source. The peer-only entry is local-inactive. |
| A locally active ES MAC advertises sequence 0. One peer learns it outside the ES and moves it onto the ES. A second peer supplies a proxy Type-2 with sequence 1. | Keep the local ES FDB entry. | Keep the MAC locally active and advance Zebra's sequence and the local Type-2 advertisement to 1 in both learning modes. |
| ES peer holds a static entry. Delete the kernel entry, then withdraw the peer. | Deliver the completed local delete to the post-kernel provider. | Withdraw the MAC. |
| A locally inactive MAC has one active or proxy ES path. Detach the access port from the bridge, then withdraw the last path. | The detach clears the access-port FDB entry. | Remove the MAC and withdraw any local Type-2 advertisement even though the ES has no bridge. |
| A locally inactive MAC has one active or proxy ES path. Bring the access port down with ES redirect disabled and wait for VXLAN fallback. Then withdraw the last path while the ES next-hop group remains active. | Post-kernel completion confirms the delete. The VXLAN bridge and self rows are both gone. | Remove the MAC and withdraw any local Type-2 advertisement. The active path uses hold expiry and the proxy path is removed immediately. |

The race tests hold work before the kernel, observe Zebra or BGP after each
event, and then release the queue. The old FDB entry can stay in place while
work is held. Zebra and BGP can temporarily withdraw a MAC when neither source
is present. A later dataplane completion or a later FDB write orders the final
checks after kernel execution. A zero MAC hold time lets the tests drive peer
removal by withdrawing BGP.

| Starting state and event order with writes held | Kernel and dataplane after release | Zebra and BGP |
| --- | --- | --- |
| Remote install completed, still queued, or its VXLAN `self` entry is absent. ASIC learn before BGP withdrawal, or BGP withdrawal before ASIC learn. | Install the local `extern_learn` entry. Remove both old remote entries. Observe remote add and delete in order. | Advertise the ASIC MAC, then withdraw it on ASIC aging. |
| ASIC MAC installed. BGP move before ASIC age-out, ASIC age-out before the BGP update, or an existing lower-sequence BGP path at age-out. Send a duplicate ASIC delete. | Keep the remote bridge and VXLAN entries. Remove the old access-port entry. | Select the remote VTEP, including fallback to an existing path without a fresh update. Withdraw the local advertisement. |
| Only the ASIC or the ES peer owns the MAC. Add the other source before deleting the first, or delete the first before adding the other. | Keep the surviving ES port entry and clear it after the last source leaves. | Advertise the surviving source. The peer-only MAC is local-inactive and the ASIC-only MAC is active. |
| The ASIC and two ES peers own the MAC. Age the ASIC source, then withdraw either peer while the static write is queued. Withdraw the last peer after it is installed. | Keep the ES port entry through the first withdrawal and remove it after the last. | Advertise the peer-backed MAC until the last path withdraws. |
| An active ES peer supplies a local-inactive MAC and another peer supplies a proxy path. Withdraw the active Type-2 route and expire the hold timer. Withdraw the last proxy after the queue drains. | Keep the static ES pin through expiry with no delete or reinstall. Remove it when the last proxy withdraws. | Clear peer-active and withdraw the local Type-2 advertisement at expiry. Keep the incoming proxy and the local-inactive MAC until the proxy withdraws. |
| A locally active MAC advertises sequence 0 on one ES. A proxy update at sequence 0 wins on a different local ES. | The original ES entry can remain while writes are held. | While writes are held, Zebra keeps the MAC active and BGP advertises the new ESI at sequence 0 in both learning modes. |
