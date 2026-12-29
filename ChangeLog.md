# ChangeLog

## 0.4.3

* Copy joined chunks only when both are small
  [#368](https://github.com/kazu-yamamoto/quic/pull/368)
* Keep only the newest packet numbers to acknowledge
  [#369](https://github.com/kazu-yamamoto/quic/pull/369)

## 0.4.2

* Validate a new path without stalling, and hold GSO to its limit
  [#337](https://github.com/kazu-yamamoto/quic/pull/337)
* Pad PATH_CHALLENGE to 1200 bytes whenever the limit permits
  [#338](https://github.com/kazu-yamamoto/quic/pull/338)
* Update the 1-RTT keys before the limit of the AEAD
  [#340](https://github.com/kazu-yamamoto/quic/pull/340)
* Bound the stream data queued on a connection
  [#342](https://github.com/kazu-yamamoto/quic/pull/342)
* Give the token its room in Initial packets
  [#343](https://github.com/kazu-yamamoto/quic/pull/343)
* Acknowledge Initial and Handshake packets immediately
  [#344](https://github.com/kazu-yamamoto/quic/pull/344)
* Merge control frames only where they fit in a packet
  [#345](https://github.com/kazu-yamamoto/quic/pull/345)
* Expand and convert CONNECTION_CLOSE in the handshake
  [#346](https://github.com/kazu-yamamoto/quic/pull/346)
* Open a stream by STOP_SENDING and MAX_STREAM_DATA too
  [#347](https://github.com/kazu-yamamoto/quic/pull/347)
* Repeat CONNECTION_CLOSE while the peer talks on
  [#348](https://github.com/kazu-yamamoto/quic/pull/348)
* Match an Initial by the CID the client chose for the server
  [#349](https://github.com/kazu-yamamoto/quic/pull/349)
* Answer a path probe on the path it came in on
  [#350](https://github.com/kazu-yamamoto/quic/pull/350)
* Do not take a FIN being sent for unsent when the peer closes
  [#351](https://github.com/kazu-yamamoto/quic/pull/351)
* Start congestion control and the RTT afresh on a new path
  [#352](https://github.com/kazu-yamamoto/quic/pull/352)
* Report for how long an ACK was held back
  [#353](https://github.com/kazu-yamamoto/quic/pull/353)
* Check what the peer says of the versions
  [#354](https://github.com/kazu-yamamoto/quic/pull/354)
* Pick free ports for the tests
  [#355](https://github.com/kazu-yamamoto/quic/pull/355)
* Take RTT samples as they are measured
  [#356](https://github.com/kazu-yamamoto/quic/pull/356)
* Let the congestion window grow only if it is made use of
  [#357](https://github.com/kazu-yamamoto/quic/pull/357)
* Pace the packets sent
  [#358](https://github.com/kazu-yamamoto/quic/pull/358)
* Need network 4.0 on Windows
  [#359](https://github.com/kazu-yamamoto/quic/pull/359)
* Share the system certificate store among connections
  [#360](https://github.com/kazu-yamamoto/quic/pull/360)
* Follow a peer to a third address during a validation
  [#362](https://github.com/kazu-yamamoto/quic/pull/362)
* Ignore coalesced packets for another connection ID
  [#363](https://github.com/kazu-yamamoto/quic/pull/363)
* Need network 4.0.1 on Windows
  [#364](https://github.com/kazu-yamamoto/quic/pull/364)
* Match on the role before taking a field of RoleInfo
  [#365](https://github.com/kazu-yamamoto/quic/pull/365)

## 0.4.1

No change to the library: two timing-dependent tests are made robust
under load (#330).

* Unify the util programs with the util spec
  [#329](https://github.com/kazu-yamamoto/quic/pull/329)
* Make the idle restart and key update tests robust
  [#331](https://github.com/kazu-yamamoto/quic/pull/331)

## 0.4.0

A major release.  QUIC's 62-bit integers (stream IDs, error codes, byte
counts) and `Microseconds` are `Int64`.  The connection's threads are
run under time-manager's thread managers and told to stop rather than
killed; a server drains its connections for `scShutdownGrace` (5 sec)
before closing them.  `closeStreamWith` now takes an `STM` action to give
up waiting for the FIN.  `ResumptionInfo` is no longer `Serialise`: use
`encodeResumptionInfo` and `decodeResumptionInfo`.  New: `runWith` for a
client to give up, the `*With` and `*STM` variants of the waits and
stream operations, `waitServerStoppingSTM`, `setNormalClose`,
`keepAlive` and `recvDatagramWith`.  It requires time-manager 0.5.3 and
tls 2.7.

* Use Int64 for QUIC's 62-bit integers
  [#252](https://github.com/kazu-yamamoto/quic/pull/252)
* Use Int64 for Microseconds and keep timers within an Int
  [#253](https://github.com/kazu-yamamoto/quic/pull/253)
* Run the build and the tests on i386 as well
  [#254](https://github.com/kazu-yamamoto/quic/pull/254)
* Take tls for the i386 job from its main
  [#255](https://github.com/kazu-yamamoto/quic/pull/255)
* Wait for the server's connections in STM, and drop the unused timeout
  [#257](https://github.com/kazu-yamamoto/quic/pull/257)
* Let a client give up in STM
  [#258](https://github.com/kazu-yamamoto/quic/pull/258)
* Give up a client connection with a result: runGivingUp
  [#259](https://github.com/kazu-yamamoto/quic/pull/259)
* Supervise the idle timeout with a watchdog, and keep a connection alive
  [#260](https://github.com/kazu-yamamoto/quic/pull/260)
* Build quic-server again: the idle timeout is an Int64
  [#261](https://github.com/kazu-yamamoto/quic/pull/261)
* CI: run the i386 container without Docker's seccomp profile
  [#264](https://github.com/kazu-yamamoto/quic/pull/264)
* Run the protocol threads and the application under thread managers, not async, and record why the connection ended
  [#267](https://github.com/kazu-yamamoto/quic/pull/267)
* setNormalClose: close a normal end with the application's code
  [#268](https://github.com/kazu-yamamoto/quic/pull/268)
* Drop a 0-RTT packet the client receives without decrypting it
  [#270](https://github.com/kazu-yamamoto/quic/pull/270)
* Let closeStreamWith give up waiting for the FIN
  [#271](https://github.com/kazu-yamamoto/quic/pull/271)
* Add recvStreamWith and acceptStreamWith
  [#272](https://github.com/kazu-yamamoto/quic/pull/272)
* Let a client give up on its action after a normal close
  [#273](https://github.com/kazu-yamamoto/quic/pull/273)
* Wait for a server's closers before run returns
  [#274](https://github.com/kazu-yamamoto/quic/pull/274)
* Keep a socket made in rebind from being left to nobody
  [#275](https://github.com/kazu-yamamoto/quic/pull/275)
* Drop serialise for tls 2.7
  [#276](https://github.com/kazu-yamamoto/quic/pull/276)
* Pin tls to hs-tls 0539aab7
  [#277](https://github.com/kazu-yamamoto/quic/pull/277)
* Pin tls to hs-tls 4e0e6f9c
  [#278](https://github.com/kazu-yamamoto/quic/pull/278)
* Pin tls to hs-tls 3c317089
  [#279](https://github.com/kazu-yamamoto/quic/pull/279)
* Give up the flush, close on cancel, rethrow closer kills
  [#280](https://github.com/kazu-yamamoto/quic/pull/280)
* Bind an unconnected client socket when it is made
  [#281](https://github.com/kazu-yamamoto/quic/pull/281)
* Tell the server at once of a client's own protocol error
  [#282](https://github.com/kazu-yamamoto/quic/pull/282)
* Wait for a server's closers by their PTO, not a fixed 3 sec
  [#283](https://github.com/kazu-yamamoto/quic/pull/283)
* util: stop the client and the server cleanly
  [#284](https://github.com/kazu-yamamoto/quic/pull/284)
* Add STM and give-up versions of the handshake waits
  [#285](https://github.com/kazu-yamamoto/quic/pull/285)
* Let a server drain its connections before closing them
  [#286](https://github.com/kazu-yamamoto/quic/pull/286)
* Make scShutdownGrace 5 sec by default
  [#287](https://github.com/kazu-yamamoto/quic/pull/287)
* Pin hs-tls 9be7dee2
  [#288](https://github.com/kazu-yamamoto/quic/pull/288)
* Export scShutdownGrace from Network.QUIC.Server
  [#289](https://github.com/kazu-yamamoto/quic/pull/289)
* Rename runGivingUp to runWith; unify the util programs
  [#290](https://github.com/kazu-yamamoto/quic/pull/290)
* Use forkManagedResult of time-manager and pin hs-tls 7034f668
  [#291](https://github.com/kazu-yamamoto/quic/pull/291)
* util: print Gave up as the other clients do, and report I/O errors in one line
  [#292](https://github.com/kazu-yamamoto/quic/pull/292)
* Address the minor items of audit 4
  [#293](https://github.com/kazu-yamamoto/quic/pull/293)
* Security fixes of 0.3.26 for main
  [#294](https://github.com/kazu-yamamoto/quic/pull/294)
* Check the server's handshake deadline before taking a packet
  [#295](https://github.com/kazu-yamamoto/quic/pull/295)
* util: on Windows, the second Ctrl-C throws UserInterrupt, which main turns into exit 1
  [#296](https://github.com/kazu-yamamoto/quic/pull/296)
* Let waitPeerCIDWithin end with the connection, and add @since to recvDatagramSTM
  [#297](https://github.com/kazu-yamamoto/quic/pull/297)
* Refuse retry_source_connection_id from a server we took no Retry from
  [#299](https://github.com/kazu-yamamoto/quic/pull/299)
* Take a repeated HANDSHAKE_DONE once
  [#300](https://github.com/kazu-yamamoto/quic/pull/300)
* Answer PATH_CHALLENGE in 0-RTT
  [#301](https://github.com/kazu-yamamoto/quic/pull/301)
* Take only the first Initial's Source CID, and drop long header packets with another
  [#302](https://github.com/kazu-yamamoto/quic/pull/302)
* Use a monotonic clock for timers, keeping the wall clock for tokens and qlog's reference_time
  [#303](https://github.com/kazu-yamamoto/quic/pull/303)
* Read streamResetTx with readTVarIO in isTxStreamReset
  [#304](https://github.com/kazu-yamamoto/quic/pull/304)
* Take the next peer CID there is, not only n + 1
  [#305](https://github.com/kazu-yamamoto/quic/pull/305)
* Answer Version Negotiation by the invariants, for any long header packet of an unknown version
  [#306](https://github.com/kazu-yamamoto/quic/pull/306)
* Put a connection's cleanup in place before its thread runs
  [#308](https://github.com/kazu-yamamoto/quic/pull/308)
* Fix qlog's reference_time to the time at base, and tidy comments and @since from the last PRs
  [#309](https://github.com/kazu-yamamoto/quic/pull/309)
* Drop async from quic-client
  [#310](https://github.com/kazu-yamamoto/quic/pull/310)
* Let the caller supply the client socket with ccSocket
  [#311](https://github.com/kazu-yamamoto/quic/pull/311)
* Order the default ciphers by what the CPU accelerates
  [#312](https://github.com/kazu-yamamoto/quic/pull/312)
* Do not go back to a peer CID retired during a failed migration
  [#313](https://github.com/kazu-yamamoto/quic/pull/313)
* Follow a client back to the address it left
  [#314](https://github.com/kazu-yamamoto/quic/pull/314)
* Set the loss detection timer under a lock
  [#315](https://github.com/kazu-yamamoto/quic/pull/315)
* Let the perf client close the connection
  [#317](https://github.com/kazu-yamamoto/quic/pull/317)
* Send with UDP GSO and receive with UDP GRO on Linux
  [#316](https://github.com/kazu-yamamoto/quic/pull/316)
* Remove unreachable error calls
  [#318](https://github.com/kazu-yamamoto/quic/pull/318)
* Hold contiguous stream data as one fragment
  [#319](https://github.com/kazu-yamamoto/quic/pull/319)
* Keep the header protection mask right after a key update
  [#321](https://github.com/kazu-yamamoto/quic/pull/321)
* Run the end-to-end tests for each cipher suite
  [#323](https://github.com/kazu-yamamoto/quic/pull/323)
* Let a connection start a key update
  [#324](https://github.com/kazu-yamamoto/quic/pull/324)
* Bound out-of-order data by the receive window, fragments charged
  [#326](https://github.com/kazu-yamamoto/quic/pull/326)
* Take time-manager 0.5.3 and tls 2.7.0 from Hackage
  [#328](https://github.com/kazu-yamamoto/quic/pull/328)

## 0.3.28

Fixes #320, reported by zpzgone: after a 1-RTT key update with AES-GCM,
packets were sent under a stale header protection mask (since 0.3.6).
Out-of-order stream data is now held as joined fragments and bounded by
the receive windows.

* Keep the header protection mask right after a key update (v0.3)
  [#322](https://github.com/kazu-yamamoto/quic/pull/322)
* Cipher suite and key update end-to-end tests for v0.3
  [#325](https://github.com/kazu-yamamoto/quic/pull/325)
* Reassembly fixes for v0.3
  [#327](https://github.com/kazu-yamamoto/quic/pull/327)

## 0.3.27

A fix for the 0.3.26 handshake timeout, which a peer that kept sending
packets never met.

* Check the server's handshake deadline before taking a packet
  [#298](https://github.com/kazu-yamamoto/quic/pull/298)

## 0.3.26

Security fixes against unauthenticated peers, reported by Yuqi Qiu and
Xiang Li, Nankai University (AOSP Lab).  Adds `scMaxHandshakes` and
`scMaxHandshakesPerAddress`.

* Bound the packets kept until their keys are there
* Restart the idle timer only on packets that decrypt
* Give a server's handshake 10 seconds
* Answer with a Retry or refuse over limits on handshakes going on
* Limit CONNECTION_REFUSED to 100 a second

## 0.3.25

From the v0.3 branch: main goes on to 0.4, whose types change.  Fixes
#269, a client decrypting forged 0-RTT packets.  Adds
`waitAcceptableSTM`, `waitReadableSTM` and `waitFinishedSTM`.

* Give up waiting for a state once the connection is closed
  [#243](https://github.com/kazu-yamamoto/quic/pull/243)
* Wake what waits on the connection however it ends
  [#244](https://github.com/kazu-yamamoto/quic/pull/244)
* Leave the socket to the connection when the client reader goes idle
  [#245](https://github.com/kazu-yamamoto/quic/pull/245)
* Add waitAcceptableSTM and waitReadableSTM
  [#246](https://github.com/kazu-yamamoto/quic/pull/246)
* Give the application time to finish once the protocol threads fail
  [#247](https://github.com/kazu-yamamoto/quic/pull/247)
* Wait for deadlines in STM instead of System.Timeout
  [#248](https://github.com/kazu-yamamoto/quic/pull/248)
* Restart the idle timer on the first ack-eliciting packet sent
  [#249](https://github.com/kazu-yamamoto/quic/pull/249)
* Let the protocol threads return when the connection ends
  [#250](https://github.com/kazu-yamamoto/quic/pull/250)
* Keep transport parameter keys as the 62-bit integers they are
  [#251](https://github.com/kazu-yamamoto/quic/pull/251)
* Export waitFinishedSTM
  [#256](https://github.com/kazu-yamamoto/quic/pull/256)
* Take a refused send for loss (part of)
  [#263](https://github.com/kazu-yamamoto/quic/pull/263)
* Keep the client reader on receive errors (part of)
  [#265](https://github.com/kazu-yamamoto/quic/pull/265)
* Ask the protocol threads to end on the application's failure, rather than cancel them
  [#266](https://github.com/kazu-yamamoto/quic/pull/266)
* Drop a 0-RTT packet the client receives without decrypting it
  [#269](https://github.com/kazu-yamamoto/quic/issues/269)

## 0.3.24

`sendDatagram` throws `ConnectionIsClosed` for a DATAGRAM too large for a
packet.  In `Network.QUIC.Internal`, `getIdleTimeout` replaces
`readMinIdleTimeout`, `streamResetTx` is a `TVar TxReset`, and
`adjustForRetransmit` takes `StreamResets`.

* Discard a packet whose packet number is processed already
  [#235](https://github.com/kazu-yamamoto/quic/pull/235)
* Resend no STREAM frame of a stream we have reset
  [#236](https://github.com/kazu-yamamoto/quic/pull/236)
* Treat an idle timeout of 0 as none and raise it to 3 PTOs
  [#237](https://github.com/kazu-yamamoto/quic/pull/237)
* Take what a handshake packet tells only once it decrypts
  [#238](https://github.com/kazu-yamamoto/quic/pull/238)
* Forget the receive queue of a connection by its source when it ends
  [#239](https://github.com/kazu-yamamoto/quic/pull/239)
* Count nothing for a stream reset while sendStream waits
  [#240](https://github.com/kazu-yamamoto/quic/pull/240)
* Keep DATAGRAMs within a packet
  [#241](https://github.com/kazu-yamamoto/quic/pull/241)
* Keep the receive queue of a connection by its source until it ends
  [#242](https://github.com/kazu-yamamoto/quic/pull/242)

## 0.3.23

Adds `scMaxConnections` to `ServerConfig` and `setMaxBidiStreams` and
`setMaxUniStreams` to `Network.QUIC`.  In `Network.QUIC.Internal`,
`newRecvQ` takes a `RecvBudget`, `getMyStreamId` takes a `StreamId`,
`queueTx` and `checkBlocked` are in `STM`, the DATAGRAM queue is a
`DatagramQ`, and `setPeerCIDAndRetireCIDs` is replaced by
`addPeerCIDAndRetire`.

* Take the flow control window in the transaction that finds it
  [#224](https://github.com/kazu-yamamoto/quic/pull/224)
* Add a new peer CID along with the retirement it asks for
  [#225](https://github.com/kazu-yamamoto/quic/pull/225)
* Drop a DATAGRAM when too many wait for the application
  [#227](https://github.com/kazu-yamamoto/quic/pull/227)
* Share one byte budget among a server's receive queues
  [#228](https://github.com/kazu-yamamoto/quic/pull/228)
* Refuse a connection over scMaxConnections with CONNECTION_REFUSED
  [#229](https://github.com/kazu-yamamoto/quic/pull/229)
* Let the application set how many streams the peer may open
  [#230](https://github.com/kazu-yamamoto/quic/pull/230)
* Require a Retry of a client whose token validates nothing
  [#231](https://github.com/kazu-yamamoto/quic/pull/231)
* Check a unidirectional stream against the unidirectional streams we opened
  [#232](https://github.com/kazu-yamamoto/quic/pull/232)
* Answer a frame received in 0-RTT in 1-RTT
  [#233](https://github.com/kazu-yamamoto/quic/pull/233)
* Make no congestion event and send no PING for lost ACK-only packets
  [#234](https://github.com/kazu-yamamoto/quic/pull/234)

## 0.3.22

Requires crypto-token 0.2.1.  The public API is unchanged.  In
`Network.QUIC.Internal`, `TxStreamData` carries its offset, `OutPathProbe`
carries a CID, `PathInfo` has `pathSocket`, `rpPeerAddr` carries the
socket, and `Connection` has `peerLimitsReset`.

* Send each path's packets on the socket its packets came in on
  [#217](https://github.com/kazu-yamamoto/quic/pull/217)
* Give queued stream data its offset when it is queued
  [#218](https://github.com/kazu-yamamoto/quic/pull/218)
* Keep a CID for each path while a migration is validated
  [#219](https://github.com/kazu-yamamoto/quic/pull/219)
* Leave the PTO probe for the path in use
  [#220](https://github.com/kazu-yamamoto/quic/pull/220)
* Hold a stream added during a reset of the limits to the new ones
  [#221](https://github.com/kazu-yamamoto/quic/pull/221)
* Require crypto-token 0.2.1
  [#222](https://github.com/kazu-yamamoto/quic/pull/222)

## 0.3.21

Requires tls 2.5.1 and async 2.2, and allows iproute 1.8 and unix-time
0.6.  A server now keeps the limits 0-RTT is held to in the session
(`sessionAppData`, which it overwrites) and refuses 0-RTT if it allows less
now; a session saved without them, e.g. by tls 2.5.0, gets no 0-RTT.  A
client whose 0-RTT is not accepted drops the limits it remembered, but
what it already sent in 0-RTT is still resent as 1-RTT.  In
`Network.QUIC.Internal`, `connAbortRequest` holds an exception, `Output`
has `OutPathProbe`, and `SendChallenge` keeps a list of payloads.

* Release lost candidates only on a 1-RTT ACK
  [#204](https://github.com/kazu-yamamoto/quic/pull/204)
* Follow RFC 9002 A.8 in choosing the PTO space
  [#205](https://github.com/kazu-yamamoto/quic/pull/205)
* Decode ACK_ECN as ACK
  [#206](https://github.com/kazu-yamamoto/quic/pull/206)
* Refuse an empty NEW_TOKEN
  [#207](https://github.com/kazu-yamamoto/quic/pull/207)
* Do not check the QUIC bit of Version Negotiation
  [#208](https://github.com/kazu-yamamoto/quic/pull/208)
* Go back to the old path as soon as the peer is heard there
  [#209](https://github.com/kazu-yamamoto/quic/pull/209)
* Challenge the old path too on a migration
  [#210](https://github.com/kazu-yamamoto/quic/pull/210)
* Ask the protocol threads to end instead of throwing to the main thread
  [#211](https://github.com/kazu-yamamoto/quic/pull/211)
* Reset the remembered limits when 0-RTT is rejected
  [#212](https://github.com/kazu-yamamoto/quic/pull/212)
* Refuse 0-RTT when the server allows less than it did
  [#213](https://github.com/kazu-yamamoto/quic/pull/213)
* Require async 2.2
  [#214](https://github.com/kazu-yamamoto/quic/pull/214)
* Reset the remembered limits whenever 0-RTT is not accepted
  [#215](https://github.com/kazu-yamamoto/quic/pull/215)
* Send the path challenge again with a new payload until answered
  [#216](https://github.com/kazu-yamamoto/quic/pull/216)

## 0.3.20

Requires network 3.2.12, and allows tls 2.5.  `closeStream` and
`resetStream` now send STOP_SENDING while the peer has not finished the
stream, and `closeStreamWith` gives its error code.  `abortConnection`
returns at once instead of waiting for the exception to be taken.
`Network.QUIC.Internal.rebind` loses its `Microseconds` argument, and
the `Delay` of an ACK frame is a newtype of its own, with `noDelay`.

* Keep held stream fragments disjoint
  [#179](https://github.com/kazu-yamamoto/quic/pull/179)
* Give RESET_STREAM the final size of what was queued
  [#180](https://github.com/kazu-yamamoto/quic/pull/180)
* Scale ACK Delay by the peer's ack_delay_exponent
  [#181](https://github.com/kazu-yamamoto/quic/pull/181)
* Cap the size of ACK frames
  [#182](https://github.com/kazu-yamamoto/quic/pull/182)
* Discard Version Negotiation and Retry once a packet is processed
  [#183](https://github.com/kazu-yamamoto/quic/pull/183)
* Fail version negotiation when no version is in common
  [#184](https://github.com/kazu-yamamoto/quic/pull/184)
* Keep the dispatcher receiving after any number of failed receives
  [#185](https://github.com/kazu-yamamoto/quic/pull/185)
* Answer every STOP_SENDING and NEW_CONNECTION_ID
  [#186](https://github.com/kazu-yamamoto/quic/pull/186)
* Honor the peer's max_udp_payload_size
  [#187](https://github.com/kazu-yamamoto/quic/pull/187)
* Decode a packet number against the largest in its own space
  [#188](https://github.com/kazu-yamamoto/quic/pull/188)
* Close with FRAME_ENCODING_ERROR on a frame cut short
  [#189](https://github.com/kazu-yamamoto/quic/pull/189)
* Close the socket rebind replaced even if the connection ends first
  [#190](https://github.com/kazu-yamamoto/quic/pull/190)
* Close the socket rebind makes if its connect fails
  [#191](https://github.com/kazu-yamamoto/quic/pull/191)
* Close the client's socket when the peer ends the connection
  [#192](https://github.com/kazu-yamamoto/quic/pull/192)
* Stop the watch dog instead of spinning when its socket fails
  [#193](https://github.com/kazu-yamamoto/quic/pull/193)
* Let the client honor a CONNECTION_CLOSE with NO_ERROR
  [#194](https://github.com/kazu-yamamoto/quic/pull/194)
* Make a stateless reset smaller than the packet it answers
  [#195](https://github.com/kazu-yamamoto/quic/pull/195)
* Move the server to a new path only for a packet that decrypts
  [#196](https://github.com/kazu-yamamoto/quic/pull/196)
* Give up a path validation in time and go back to the old path
  [#197](https://github.com/kazu-yamamoto/quic/pull/197)
* Bound the streams kept after the application closes them
  [#198](https://github.com/kazu-yamamoto/quic/pull/198)
* Close our sockets only where no thread is inside a call on them
  [#199](https://github.com/kazu-yamamoto/quic/pull/199)
* Count received stream data by the largest offset
  [#200](https://github.com/kazu-yamamoto/quic/pull/200)
* Take a stream out of the table and note its frames in one transaction each
  [#201](https://github.com/kazu-yamamoto/quic/pull/201)
* Use remembered limits only for 0-RTT and refuse ones lowered under it
  [#202](https://github.com/kazu-yamamoto/quic/pull/202)
* Ask a connection to abort instead of throwing to its main thread
  [#203](https://github.com/kazu-yamamoto/quic/pull/203)

## 0.3.19

* The dispatcher is stopped by the stop variable alone: it waits for that
  and for its receive at once, through network's `recvFromWith`.  The
  empty datagram it used to be woken with, and the machinery which sent
  it, are gone.
* `rebind` retires the reader of the socket it replaces rather than
  closing that socket under it, and the reader's idle timeout is waited
  for rather than thrown.  A close ends a thread blocked on a descriptor
  only because the event manager says so, and that is being removed.
  (#173)
* The dispatcher's receive tells a closed socket from a datagram's
  failure with network's `isClosedSocketError` rather than by comparing
  the error type here.
* Requires network 3.2.10.
* The closer's drain gives up on its receive at the deadline rather than
  having `timeout` abandon it, so the six calls it could leave behind, and
  the close which ended them, are gone.
* `killReaders` retires the reader of the current socket before
  `stopAfter` throws into the managed threads, which does not reach one
  blocked in a socket call on Windows.
* `Network.QUIC.Windows` is removed.  It ran a blocking call on a thread
  of its own and abandoned it, which held only because the socket was
  closed soon after; network's `withReadable` cancels the call instead.

## 0.3.18

* The threads of a connection are owned by `time-manager`'s
  `ThreadManager`, and counted from before each fork.
  [#174](https://github.com/kazu-yamamoto/quic/pull/174)
* A server waits for its connections before returning, instead of giving
  them one second and returning while they still use the caller's sockets.
  [#174](https://github.com/kazu-yamamoto/quic/pull/174)
* Requires `time-manager` 0.5.

## 0.3.17

* Security fix: bound what an unauthenticated packet can take.
  [#168](https://github.com/kazu-yamamoto/quic/pull/168)
* Allow crypton 2.2 and the x509 family at 1.10.

## 0.3.16

* Stop waiting for a socket to be readable, and run on Windows.
  [#161](https://github.com/kazu-yamamoto/quic/pull/161)
* Count what arrives after the application has closed a stream.
  [#163](https://github.com/kazu-yamamoto/quic/pull/163)
* Say that Windows needs the native I/O manager.
  [#164](https://github.com/kazu-yamamoto/quic/pull/164)
* Stop forking a thread for every datagram a server receives.
  [#165](https://github.com/kazu-yamamoto/quic/pull/165)

## 0.3.15

* Add `scInstallShutdownHandler` to stop a server.
  [#159](https://github.com/kazu-yamamoto/quic/pull/159)
* Tell the peers when the server stops.
  [#159](https://github.com/kazu-yamamoto/quic/pull/159)
* Send the first CONNECTION_CLOSE before leaving the connection.
  [#159](https://github.com/kazu-yamamoto/quic/pull/159)
* Set `SO_REUSEPORT` on macOS and the BSDs.
  [#159](https://github.com/kazu-yamamoto/quic/pull/159)

## 0.3.14

* Count the frame headers when packing many streams into one packet.
  [#153](https://github.com/kazu-yamamoto/quic/pull/153)
* Hold a client sending 0-RTT to the limits of the previous connection.
  [#156](https://github.com/kazu-yamamoto/quic/pull/156)
* Refuse a NEW_CONNECTION_ID that contradicts an earlier one.
  [#157](https://github.com/kazu-yamamoto/quic/pull/157)
* Refuse a RETIRE_CONNECTION_ID for the connection ID it arrived on.
  [#158](https://github.com/kazu-yamamoto/quic/pull/158)

## 0.3.13

* A debug write can no longer end the connection it describes.
  [#148](https://github.com/kazu-yamamoto/quic/pull/148)
* A qlog write can no longer end the connection either.
  [#150](https://github.com/kazu-yamamoto/quic/pull/150)
* Free what a failed setup took.
  [#149](https://github.com/kazu-yamamoto/quic/pull/149)
* The header protection mask no longer leaks a buffer for every coder.
  [#151](https://github.com/kazu-yamamoto/quic/pull/151)

## 0.3.12

* Tell the peer before waiting for the application.
  [#141](https://github.com/kazu-yamamoto/quic/pull/141)
* Set the QUIC Bit in a Stateless Reset.
  [#137](https://github.com/kazu-yamamoto/quic/pull/137)
* Send INTERNAL_ERROR when a connection ends of an unexpected exception.
  [#140](https://github.com/kazu-yamamoto/quic/pull/140)
* Count what the application never reads against the connection's window.
  [#142](https://github.com/kazu-yamamoto/quic/pull/142)
* Keep the AEAD limits of RFC 9001 Sec 6.6.
  [#145](https://github.com/kazu-yamamoto/quic/pull/145)
  [#147](https://github.com/kazu-yamamoto/quic/pull/147)
* Refuse a RETIRE_CONNECTION_ID we never issued.
  [#144](https://github.com/kazu-yamamoto/quic/pull/144)
* Say which thread ended a server connection.
  [#138](https://github.com/kazu-yamamoto/quic/pull/138)
  [#139](https://github.com/kazu-yamamoto/quic/pull/139)

## 0.3.11

* Bind an address validation token to the address it was issued to.
  [#133](https://github.com/kazu-yamamoto/quic/pull/133)
* Hold a peer to the final size it gave for a stream.
  [#136](https://github.com/kazu-yamamoto/quic/pull/136)
* Open the stream a STREAM_DATA_BLOCKED arrives for.
  [#134](https://github.com/kazu-yamamoto/quic/pull/134)
* The default `initial_max_streams_uni` is 10, where it was 3.
  [#135](https://github.com/kazu-yamamoto/quic/pull/135)
* Say why a server connection ended.
  [#138](https://github.com/kazu-yamamoto/quic/pull/138)

## 0.3.10

* Hand the application a stream only once its first frame is read.
  [#131](https://github.com/kazu-yamamoto/quic/pull/131)
* Keep the Initial keys of the version the client addressed us in.
  [#132](https://github.com/kazu-yamamoto/quic/pull/132)
* Build without warnings.

## 0.3.9

* Keep the peer's open streams within `initial_max_streams`.
  [#124](https://github.com/kazu-yamamoto/quic/pull/124)
* Count what cannot be read against the anti-amplification limit.
  [#128](https://github.com/kazu-yamamoto/quic/pull/128)
* Open the stream a RESET_STREAM arrives for.
  [#129](https://github.com/kazu-yamamoto/quic/pull/129)
* Set the sending part closed on STOP_SENDING, not on RESET_STREAM.
  [#125](https://github.com/kazu-yamamoto/quic/pull/125)
* Tests only.
  [#126](https://github.com/kazu-yamamoto/quic/pull/126)
  [#127](https://github.com/kazu-yamamoto/quic/pull/127)

## 0.3.8

* Tell a stream that was reset from one that ended.
  [#123](https://github.com/kazu-yamamoto/quic/pull/123)

## 0.3.7

* Don't open a closed stream again for a late copy of its data.
  [#118](https://github.com/kazu-yamamoto/quic/pull/118)
* Report a server that could not be started.
  [#119](https://github.com/kazu-yamamoto/quic/pull/119)
* Don't let one datagram take the server's dispatcher down for good.
  [#120](https://github.com/kazu-yamamoto/quic/pull/120)
* Tests only.
  [#117](https://github.com/kazu-yamamoto/quic/pull/117)
  [#121](https://github.com/kazu-yamamoto/quic/pull/121)

## 0.3.6

* Stop treating an undecryptable token as a validated address.
  [#114](https://github.com/kazu-yamamoto/quic/pull/114)
* Let the PTO probe reach a retransmission waiting for the window.
  [#115](https://github.com/kazu-yamamoto/quic/pull/115)
* Spend the PTO probe on data being held back rather than on a PING.
  [#113](https://github.com/kazu-yamamoto/quic/pull/113)
* Count only what is in flight into bytes in flight.
  [#116](https://github.com/kazu-yamamoto/quic/pull/116)
* Use crypton's one-call AES-GCM interface and remove the bundled picotls
  `fusion` engine and its cabal flag.
* ChaCha20-Poly1305 is in `defaultCiphers` on x86-64 again.
  [#111](https://github.com/kazu-yamamoto/quic/pull/111)
* Tests and CI: fix the IOSpec relay and keep qlog for a failed job.
  [#112](https://github.com/kazu-yamamoto/quic/pull/112)

## 0.3.5

* Drop a packet whose header protection sample is not whole.
  [#95](https://github.com/kazu-yamamoto/quic/pull/95)
* Bound the CRYPTO data held out of order.
  [#96](https://github.com/kazu-yamamoto/quic/pull/96)
* Decode the peer's transport parameters without raising BufferOverrun.
  [#97](https://github.com/kazu-yamamoto/quic/pull/97)
* Refuse a transport parameter sent twice, and stream limits past 2^60.
  [#105](https://github.com/kazu-yamamoto/quic/pull/105)
* Stop the sender deadlocking on a congestion window it cannot free.
  [#103](https://github.com/kazu-yamamoto/quic/pull/103)
* Leave the peer a whole header protection sample when encoding.
  [#104](https://github.com/kazu-yamamoto/quic/pull/104)
* Bound a connection id and a Retry packet in the long header decoder.
  [#106](https://github.com/kazu-yamamoto/quic/pull/106)
* Bound how many pieces a stream may be held in.
  [#108](https://github.com/kazu-yamamoto/quic/pull/108)
* Check the ranges of an ACK frame, and refuse an ACK for a packet never
  sent.
  [#109](https://github.com/kazu-yamamoto/quic/pull/109)
* Give the two ends of a connection their own qlog file.
  [#100](https://github.com/kazu-yamamoto/quic/pull/100)
* Remove the partial functions that were worth removing.
  [#107](https://github.com/kazu-yamamoto/quic/pull/107)
* Require crypton 2.0.1.
* `Network.QUIC.Internal` changed.

## 0.3.4

* Add a server option to request client certificates.
  [#94](https://github.com/kazu-yamamoto/quic/pull/94)

## 0.3.3

* RST_STREAM now contains a proper final size.
  [#93](https://github.com/kazu-yamamoto/quic/pull/93)

## 0.3.2

* Support Unreliable Datagrams extension (RFC9221)
  [#92](https://github.com/kazu-yamamoto/quic/pull/92)

## 0.3.1

* Using tls v2.4.0.
* rateLimit is now 32.

## 0.3.0

* Using "ram" instead of "memory".

## 0.2.23

* Supporting ChaCha20Poly1305 for crypton (not for Fusion)
  [#89](https://github.com/kazu-yamamoto/quic/pull/89)

## 0.2.22

* Using tls v2.2 and crypton-x509* v1.8.

## 0.2.21

* Terminating threads properly with event-poll model.

## 0.2.20

* Fix recvStream overflow on pending data.
  [#84](https://github.com/kazu-yamamoto/quic/pull/84)

## 0.2.19

* Compare the minimum packet size on packet size determination.
  [#81](https://github.com/kazu-yamamoto/quic/pull/81)

## 0.2.18

* Don't print debug information on stdout as a daemon has already
  closed it.

## 0.2.17

* Using waitReadSocketSTM properly.

## 0.2.16

* Fixing build on Windows.
  [#80](https://github.com/kazu-yamamoto/quic/pull/80)

## 0.2.15

* Defining `ccUseServerNameIndication`.
* Defining `ccOnServerCertificate`.

## 0.2.14

* Supporting SSLKEYLOGFILE.
* Supporting zer-length CID in the server side.
  [#78](https://github.com/kazu-yamamoto/quic/pull/78)

## 0.2.13

* Necessary transport parameters are now stored in ResumptionInfo.
  [#76](https://github.com/kazu-yamamoto/quic/pull/76)

## 0.2.12

* Dont' send UDP packets of size 0. (Cloudfare)
* Retransmitted NewConnectionID does not reach the limit. (AdGuard)

## 0.2.11

* `ConnectionIsClosed` now takes reason.
* `ConnectionClose NoError` is treated as an error if level is not RTT1.
* Defining `ccServerNameOverride`.
* Removing data-default.

## 0.2.10

* Fix a bug of ACK on retransmission.
* New scheme to pack ACK on handshake.
* Fix a race condition in closure. CC is broken sometime.
* Using Rate instead of TBQueue against DOS.
* Enhancing qlog.
* Cleaning up the code for migration.
* Anti-amplification for migration.
* Respecting active_connection_id_limit.
* If `ccWatchDog` is `True`, a watch dog thread is spawn to call
  `migration` when network configuration changes.
* Connected sockets again for clients. Set `ccSockConnected` to `True`
  to use connected sockets.
* Fixing time representation of qlog.

## 0.2.9

* Don't send Fin if connection is already closed.
* Using clientWantSessionResumeList for multiple tickets.

## 0.2.8

* Proper handling for stateless reset. Servers generate SRTs based on
  their CIDs. Clients check SRTs before dispatching to a Connection.
  Note that the CID of stateless reset is random.
  Test: `quic-server -o 5` and `quic-client -i`/`p`.

## 0.2.7

* Introducing `forkManaged` to manage readers of clients properly.

## 0.2.6

* Using `ServerState` instead of `killThread`.
* Don't catch asynchronous exceptions.

## 0.2.5

* Re-throwing asynchronous exceptions.

## 0.2.4

* Putting `#if` for `threadLabel`.
* Revert Timeout.hs which is accidentally committed.

## 0.2.3

* Supporting tls v2.1.3.
* Labeling threads.
* Using data-default.
* Removing `unliftio`.

## 0.2.2

# Introducing streamNotCreatedYet for STOP_SENDING.

## 0.2.1

* Using recvMsg and sendBufMsg.

## 0.2.0

* A new server architecture: only wildcard (unconnected) sockets are used.
  [#66](https://github.com/kazu-yamamoto/quic/pull/66)
* Breaking change: `ccAutoMigration` is removed. Clients always use
  unconnected sockets.

## 0.1.28

* Fixing a bug of quic bit.

## 0.1.27

* New API: `runWithSockets` for servers.

## 0.1.26

* fix syntax error, for GHC 9.2
  [#64](https://github.com/kazu-yamamoto/quic/pull/64)

## 0.1.25 (Obsoleted)

* Accidentally release on a wrong branch.

## 0.1.24

* Introducing `onConnectionEstablished` into `Hooks`.
* Preparing for tls v2.1.

## 0.1.23

* Accidentally released using a wrong branch. Deprecated on Hackage.

## 0.1.22

* Incresing activeConnectionIdLimit and fix a bug

## 0.1.21

* Workaround for 0s paddings.
* Another bug fix for packing Fin.

## 0.1.20

* Bug fix for packing Fin.
* Proper handling for MAX_STREAM_DATA
* util/{client,server} are now called util/{quic-client, quic-server}.
* Renaming two command options for util/quic-client.
* Supporting multiple targets in util/quic-client.

## 0.1.19

* Using network-control v0.1.

## 0.1.18

* Fixing a buf of 0-RTT where unidirectionalStream waits for SH.
* Introducing ccVersion to start with Version1.

## 0.1.17

* Garding the new_connection_id attack.

## 0.1.16

* Using tls v2.0.

## 0.1.15

* Support customizing ClientHooks and ServerHooks config from tls

## 0.1.14

* Using crypto-token v0.1

## 0.1.13

* Garding the path_request attack.

## 0.1.12

* Fixing build.

## 0.1.11

* Rescuing GHC 8.10, 9.0 and 9.2.

## 0.1.11

* Adding possibleMyStreams.

## 0.1.10

* Setting proper upper boundaries for the dependencies

## 0.1.9

* Using the network-control package.
* Rate control for some frames.
* Announcing MaxStreams correctly.

## 0.1.8

* Announcing MaxStreams properly.
* Terminating a connection if the peer violates flow controls.

## 0.1.7

* Using System.Timeout.timeout.

## 0.1.6

* Fixing the race condition of `timeout`.

## 0.1.5

* Catching up "tls" v1.9.0.
* Fixing the timing to set resumption tokens.

## 0.1.4

* Fixing the race of socket closure.

## 0.1.3

* Supporting `tls` v1.8.0.

## 0.1.2

* Using "crypton" instead of "cryptonite".

## 0.1.1

* Fix recvStream hanging
  [#54](https://github.com/kazu-yamamoto/quic/pull/54)
* Don't use the fusion crypto on Intel if the CPU does not
  provides enough features.
* Add cabal flag for fusion support
  [#53](https://github.com/kazu-yamamoto/quic/pull/53)

## 0.1.0

* Supporting QUICv2 and version negotiation.
* Supporting CPUs other than Intel.
* Supporting Windows.
* Using the network-udp package

## 0.0.1

* Making Haskell servers friendly with Chrome
  [#20](https://github.com/kazu-yamamoto/quic/pull/20)

## 0.0.0

* Initial version.
