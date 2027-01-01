# nim-eth - Node Discovery Protocol v5
# Copyright (c) 2020-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  std/[algorithm, times, bitops, sets, tables],
  bearssl/rand, results,
  stint, chronicles, metrics, chronos,
  ../../net/utils,
  ../../enr/enr,
  ./[node, random2]

export results, chronos.timer

declareGauge routing_table_nodes,
  "Discovery routing table nodes", labels = ["state"]

type
  RoutingTable* = object
    localId*: NodeId ## The id of our own node.
    buckets*: seq[KBucket]
    bitsPerHop: int ## This value indicates how many bits (at minimum) you get
    ## closer to finding your target per query. Practically, it tells you also
    ## how often your "not in range" branch will split off. Setting this to 1
    ## is the basic, non accelerated version, which will never split off the
    ## not in range branch and which will result in log base2 n hops per lookup.
    ## Setting it higher will increase the amount of splitting on a not in range
    ## branch (thus holding more nodes with a better keyspace coverage) and this
    ## will result in an improvement of log base(2^b) n hops per lookup.
    ipLimits: IpLimits ## IP limits for total routing table: all buckets and
    ## replacement caches.
    rng: ref HmacDrbgContext
    bannedNodes: Table[NodeId, chronos.Moment] ## Nodes can be banned from the
    ## routing table for a period until the timeout is reached. Banned nodes
    ## are removed from the routing table and not allowed to be included again
    ## until the timeout expires.

  KBucket = ref object
    istart, iend: NodeId ## Range of NodeIds this KBucket covers. This is not a
    ## simple logarithmic distance as buckets can be split over a prefix that
    ## does not cover the `localId`.
    nodes*: seq[DiscoveryNode] ## Node entries of the KBucket. Sorted according to last
    ## time seen. First entry (head) is considered the most recently seen node
    ## and the last entry (tail) is considered the least recently seen node.
    ## Here "seen" means a successful request-response. This can also not have
    ## occurred yet.
    replacementCache: seq[DiscoveryNode] ## Nodes that could not be added to the `nodes`
    ## seq as it is full and without stale nodes. This is practically a small
    ## LRU cache.
    ipLimits: IpLimits ## IP limits for bucket: node entries and replacement
    ## cache entries combined.

  ## The routing table IP limits are applied on both the total table, and on the
  ## individual buckets. In each case, the active node entries, but also the
  ## entries waiting in the replacement cache are accounted for. This way, the
  ## replacement cache can't get filled with nodes that then can't be added due
  ## to the limits that apply.
  ##
  ## As entries are not verified (=contacted) immediately before or on entry, it
  ## is possible that a malicious node could fill (poison) the routing table or
  ## a specific bucket with ENRs with IPs it does not control. The effect of
  ## this would be that a node that actually owns the IP could have a difficult
  ## time getting its ENR distributed in the DHT and as a consequence would
  ## not be reached from the outside as much (or at all). However, that node can
  ## still search and find nodes to connect to. So it would practically be a
  ## similar situation as a node that is not reachable behind the NAT because
  ## port mapping is not set up properly.
  ## There is the possibility to set the IP limit on verified (=contacted) nodes
  ## only, but that would allow for lookups to be done on a higher set of nodes
  ## owned by the same identity. This is a worse alternative.
  ## Next, doing lookups only on verified nodes would slow down discovery start
  ## up.
  TableIpLimits* = object
    tableIpLimit*: uint
    bucketIpLimit*: uint

  NodeStatus* = enum
    Added
    LocalNode
    Existing
    IpLimitReached
    ReplacementAdded
    ReplacementUpdated
    ReplacementExisting
    NoAddress
    Banned

# xor distance functions
func distance*(a, b: NodeId): UInt256 =
  ## Calculate the distance to a NodeId.
  a xor b

func logDistance*(a, b: NodeId): uint16 =
  ## Calculate the logarithmic distance between two `NodeId`s.
  ##
  ## According the specification, this is the log base 2 of the distance. But it
  ## is rather the log base 2 of the distance + 1, as else the 0 value can not
  ## be used (e.g. by FindNode call to return peer its own ENR)
  ## For NodeId of 256 bits, range is 0-256.
  let a = a.toBytesBE
  let b = b.toBytesBE
  var lz = 0
  for i in 0..<a.len:
    let x = a[i] xor b[i]
    if x == 0:
      lz += 8
    else:
      lz += bitops.countLeadingZeroBits(x)
      break
  return uint16(a.len * 8 - lz)

func idAtDistance*(id: NodeId, dist: uint16): NodeId =
  ## Calculate the "lowest" `NodeId` for given logarithmic distance.
  ## A logarithmic distance obviously covers a whole range of distances and thus
  ## potential `NodeId`s.
  # xor the NodeId with 2^(d - 1) or one could say, calculate back the leading
  # zeroes and xor those` with the id.
  id xor (1.stuint(256) shl (dist.int - 1))

const
  BUCKET_SIZE* = 16 ## Maximum amount of nodes per bucket
  REPLACEMENT_CACHE_SIZE* = 8 ## Maximum amount of nodes per replacement cache
  ## of a bucket
  ID_SIZE = 256
  DefaultBitsPerHop* = 5
  DefaultBucketIpLimit* = 2'u
  DefaultTableIpLimit* = 10'u
  DefaultTableIpLimits* = TableIpLimits(tableIpLimit: DefaultTableIpLimit,
    bucketIpLimit: DefaultBucketIpLimit)

func new(T: type KBucket, istart, iend: NodeId, bucketIpLimit: uint): T =
  KBucket(
    istart: istart,
    iend: iend,
    nodes: @[],
    replacementCache: @[],
    ipLimits: IpLimits(limit: bucketIpLimit))

func midpoint(k: KBucket): NodeId =
  k.istart + (k.iend - k.istart) div 2.u256

func len(k: KBucket): int = k.nodes.len

func ipLimitInc(r: var RoutingTable, b: KBucket, n: DiscoveryNode): bool =
  ## Check if the ip limits of the routing table and the bucket are reached for
  ## the specified `DiscoveryNode` its ip.
  ## When one of the ip limits is reached return false, else increment them and
  ## return true.
  let ip = n.address.get().ip # Node from table should always have an address

  # Apply IP limits only to globally assigned addresses. The limits defend
  # against Sybil attacks from a single public IP, which is not meaningful on a
  # private network. go-ethereum applies the same exemption.
  if ip.isLocallyAssigned():
    return true
  # Check ip limit for bucket
  if not b.ipLimits.inc(ip):
    return false
  # Check ip limit for routing table
  if not r.ipLimits.inc(ip):
    b.ipLimits.dec(ip)
    return false

  return true

func ipLimitDec(r: var RoutingTable, b: KBucket, n: DiscoveryNode) =
  ## Decrement the ip limits of the routing table and the bucket for the
  ## specified `DiscoveryNode` its ip.
  let ip = n.address.get().ip # Node from table should always have an address
  if ip.isLocallyAssigned():
    return
  b.ipLimits.dec(ip)
  r.ipLimits.dec(ip)

func ipLimitUpdate(r: var RoutingTable, b: KBucket, old, new: DiscoveryNode): bool =
  ## Move the ip limits of the routing table and the bucket from the record of
  ## `old` to that of `new`. When an ip limit is reached for `new`, the limits
  ## of `old` are kept and false is returned.
  if old.address.get().ip == new.address.get().ip:
    return true

  if not ipLimitInc(r, b, new):
    return false
  ipLimitDec(r, b, old)

  return true

func removeReplacement(r: var RoutingTable, b: KBucket, idx: int) =
  ## Remove the replacement cache entry at `idx` and its ip from the limits.
  ipLimitDec(r, b, b.replacementCache[idx])
  b.replacementCache.delete(idx)

func getNode*(r: RoutingTable, id: NodeId): Opt[DiscoveryNode]
proc replaceNode*(r: var RoutingTable, n: DiscoveryNode)
func bucketForNode(r: RoutingTable, id: NodeId): KBucket

proc banNode*(r: var RoutingTable, nodeId: NodeId, period: chronos.Duration) =
  ## Ban a node from the routing table for the given period. The node is removed
  ## from the routing table bucket or replacement cache.
  let
    currentTime = now(chronos.Moment)
    banTimeout = currentTime + period
    existingTimeout = r.bannedNodes.getOrDefault(nodeId)

  if currentTime < existingTimeout:
    # An active ban keeps the node out of the routing table and the replacement
    # cache, so there is nothing to remove.
    if existingTimeout < banTimeout:
      r.bannedNodes[nodeId] = banTimeout
    return

  # No ban, or an expired one that is not cleaned up yet. With an expired ban
  # the node could have been added again so we need to check for that case.
  r.bannedNodes[nodeId] = banTimeout

  let b = r.bucketForNode(nodeId)
  for i in 0 ..< b.replacementCache.len:
    if b.replacementCache[i].id == nodeId:
      r.removeReplacement(b, i)
      break

  let node = r.getNode(nodeId)
  if node.isSome():
    r.replaceNode(node.get())

proc isBanned*(r: RoutingTable, nodeId: NodeId): bool =
  if not r.bannedNodes.contains(nodeId):
    return false

  let
    currentTime = now(chronos.Moment)
    banTimeout = r.bannedNodes.getOrDefault(nodeId)

  currentTime < banTimeout

proc cleanupExpiredBans*(r: var RoutingTable) =
  ## Remove all expired bans from the banned nodes table
  let currentTime = now(chronos.Moment)

  var expiredIds = newSeq[NodeId]()
  for id, timeout in r.bannedNodes:
    if currentTime >= timeout:
      expiredIds.add(id)

  for id in expiredIds:
    r.bannedNodes.del(id)

proc add(k: KBucket, n: DiscoveryNode) =
  k.nodes.add(n)
  routing_table_nodes.inc()

proc remove(k: KBucket, n: DiscoveryNode): Opt[DiscoveryNode] =
  ## Remove the entry with the node id of `n` and return the removed entry.
  let i = k.nodes.find(n)
  if i == -1:
    return Opt.none(DiscoveryNode)

  let removed = k.nodes[i]
  routing_table_nodes.dec()
  if removed.seen:
    routing_table_nodes.dec(labelValues = ["seen"])
  k.nodes.delete(i)
  Opt.some(removed)

func split(k: KBucket): tuple[lower, upper: KBucket] =
  ## Split the kbucket `k` at the median id.
  let splitid = k.midpoint
  result.lower = KBucket.new(k.istart, splitid, k.ipLimits.limit)
  result.upper = KBucket.new(splitid + 1.u256, k.iend, k.ipLimits.limit)
  for node in k.nodes:
    let bucket = if node.id <= splitid: result.lower else: result.upper
    bucket.nodes.add(node)
    # Ip limits got reset because of the KBucket.new, so there is the need to
    # increment again for each added node. It should however never fail as the
    # previous bucket had the same limits. IP limits only track globally
    # assigned addresses, so locally assigned ones are not counted.
    if not node.address.get().ip.isLocallyAssigned():
      doAssert(bucket.ipLimits.inc(node.address.get().ip),
        "IpLimit increment should work as all buckets have the same limits")

  for node in k.replacementCache:
    let bucket = if node.id <= splitid: result.lower else: result.upper
    bucket.replacementCache.add(node)
    if not node.address.get().ip.isLocallyAssigned():
      doAssert(bucket.ipLimits.inc(node.address.get().ip),
        "IpLimit increment should work as all buckets have the same limits")

func inRange(k: KBucket, id: NodeId): bool =
  k.istart <= id and id <= k.iend

func contains(k: KBucket, n: DiscoveryNode): bool = n in k.nodes

func binaryGetBucketForNode*(buckets: openArray[KBucket],
                            id: NodeId): KBucket =
  ## Given a list of ordered buckets, returns the bucket for a given `NodeId`.
  ## Returns nil if no bucket in range for given `id` is found.
  let bucketPos = lowerBound(buckets, id) do(a: KBucket, b: NodeId) -> int:
    cmp(a.iend, b)

  # Prevent cases where `lowerBound` returns an out of range index e.g. at empty
  # openArray, or when the id is out range for all buckets in the openArray.
  if bucketPos < buckets.len:
    let bucket = buckets[bucketPos]
    if bucket.istart <= id and id <= bucket.iend:
      result = bucket

proc computeSharedPrefixBits(nodes: openArray[NodeId]): int =
  ## Count the number of prefix bits shared by all nodes.
  if nodes.len < 2:
    return ID_SIZE

  var mask = zero(UInt256)
  let one = one(UInt256)

  for i in 1 .. ID_SIZE:
    mask = mask or (one shl (ID_SIZE - i))
    let reference = nodes[0] and mask
    for j in 1 .. nodes.high:
      if (nodes[j] and mask) != reference: return i - 1

  for n in nodes:
    echo n.toHex()

  # Reaching this would mean that all node ids are equal.
  doAssert(false, "Unable to calculate number of shared prefix bits")

func init*(T: type RoutingTable, localId: NodeId, bitsPerHop = DefaultBitsPerHop,
    ipLimits = DefaultTableIpLimits, rng: ref HmacDrbgContext): T =
  ## Initialize the routing table for provided local node id and bitsPerHop
  ## value.
  ## `bitsPerHop` is default set to 5 as recommended by original Kademlia paper.
  RoutingTable(
    localId: localId,
    buckets: @[KBucket.new(0.u256, high(UInt256), ipLimits.bucketIpLimit)],
    bitsPerHop: bitsPerHop,
    ipLimits: IpLimits(limit: ipLimits.tableIpLimit),
    rng: rng,
    bannedNodes: Table[NodeId, chronos.Moment]())

func splitBucket(r: var RoutingTable, index: int) =
  let bucket = r.buckets[index]
  let (a, b) = bucket.split()
  r.buckets[index] = a
  r.buckets.insert(b, index + 1)

func bucketForNode(r: RoutingTable, id: NodeId): KBucket =
  result = binaryGetBucketForNode(r.buckets, id)
  doAssert(not result.isNil(),
    "Routing table should always cover the full id space")

func addReplacement(r: var RoutingTable, k: KBucket, n: DiscoveryNode): NodeStatus =
  ## Add the node to the tail of the replacement cache of the KBucket.
  ##
  ## If the replacement cache is full, the oldest (first entry) node will be
  ## removed. If the node is already in the replacement cache, it will be moved
  ## to the tail. Its record only gets replaced when the sequence number is higher.
  ## When the IP of the node has reached the IP limits for the bucket or the
  ## total routing table, the node will not be added to the replacement cache.
  ## An entry that is already in the replacement cache gets removed in that case.
  let nodeIdx = k.replacementCache.find(n)
  if nodeIdx != -1:
    let existing = k.replacementCache[nodeIdx]
    if existing.record.seqNum > n.record.seqNum:
      return ReplacementExisting

    if existing.record.seqNum == n.record.seqNum:
      # Same record, the node only gets moved to the tail.
      k.replacementCache.delete(nodeIdx)
      k.replacementCache.add(existing)

      return ReplacementExisting

    # In case of a newer record, it gets replaced and moved to the tail.
    if not ipLimitUpdate(r, k, existing, n):
      # Cannot add the new version of record because of IP limits,
      # thus remove the old stale record.
      r.removeReplacement(k, nodeIdx)
      return IpLimitReached

    k.replacementCache.delete(nodeIdx)
    k.replacementCache.add(n)

    return ReplacementUpdated
  else:
    if not ipLimitInc(r, k, n):
      return IpLimitReached

    doAssert(k.replacementCache.len <= REPLACEMENT_CACHE_SIZE)
    if k.replacementCache.len == REPLACEMENT_CACHE_SIZE:
      # Remove the oldest entry and its IPs from the limits.
      r.removeReplacement(k, 0)

    k.replacementCache.add(n)
    return ReplacementAdded

proc addNode*(r: var RoutingTable, n: DiscoveryNode): NodeStatus =
  ## Try to add the node to the routing table.
  ##
  ## First, an attempt will be done to add the node to the bucket in its range.
  ## If this fails, the bucket will be split if it is eligible for splitting.
  ## If so, a new attempt will be done to add the node. If not, the node will be
  ## added to the replacement cache.
  ##
  ## In case the node was already in the table, it will be updated if it has a
  ## newer record.
  ## When the IP of the node has reached the IP limits for the bucket or the
  ## total routing table, the node will not be added to the bucket, nor its
  ## replacement cache. A node that is already in the routing table gets
  ## replaced in that case.

  # Don't allow nodes without an address field in the ENR to be added.
  # This could also be reworked by having another Node type that always has an
  # address.
  if n.address.isNone():
    return NoAddress

  if n.id == r.localId:
    return LocalNode

  if r.isBanned(n.id):
    return Banned

  let bucket = r.bucketForNode(n.id)

  ## Check if the node is already present. If so, check if the record requires
  ## updating.
  let nodeIdx = bucket.nodes.find(n)
  if nodeIdx != -1:
    if bucket.nodes[nodeIdx].record.seqNum < n.record.seqNum:
      # In case of a newer record, it gets replaced.
      if not ipLimitUpdate(r, bucket, bucket.nodes[nodeIdx], n):
        # Cannot add the new version of record because of IP limits,
        # thus remove the old stale record.
        r.replaceNode(bucket.nodes[nodeIdx])
        return IpLimitReached
      # Copy over the seen status, we trust here that after the ENR update the
      # node will still be reachable, but it might not be the case.
      n.seen = bucket.nodes[nodeIdx].seen
      bucket.nodes[nodeIdx] = n

    return Existing

  # If the bucket has fewer than `BUCKET_SIZE` entries, it is inserted as the
  # last entry of the bucket (least recently seen node). If the bucket is
  # full, it might get split and adding is retried, else it is added as a
  # replacement.
  # Reasoning here is that adding nodes will happen for a big part from
  # lookups, which do not necessarily return nodes that are (still) reachable.
  # So, more trust is put in the own ordering by actually contacting peers and
  # newly additions are added as least recently seen (in fact they have not been
  # seen yet from our node its perspective).
  # However, in discovery v5 a node can also be added after a incoming request
  # if a handshake is done and an ENR is provided, and considering that this
  # handshake needs to be done, it is more likely that this node is reachable.
  # However, it is not certain and depending on different NAT mechanisms and
  # timers it might still fail. For this reason we currently do not add a way to
  # immediately add nodes to the most recently seen spot.
  if bucket.len < BUCKET_SIZE:
    if not ipLimitInc(r, bucket, n):
      return IpLimitReached

    bucket.add(n)
  else:
    # Bucket must be full, but lets see if it should be split the bucket.

    # Calculate the prefix shared by all nodes in the bucket's range, not the
    # ones actually in the bucket.
    let depth = computeSharedPrefixBits(@[bucket.istart, bucket.iend])
    # Split if the bucket has the local node in its range or if the depth is not
    # congruent to 0 mod `bitsPerHop`
    if bucket.inRange(r.localId) or
        (depth mod r.bitsPerHop != 0 and depth != ID_SIZE):
      r.splitBucket(r.buckets.find(bucket))
      return r.addNode(n) # retry adding
    else:
      # When bucket doesn't get split the node is added to the replacement cache
      return r.addReplacement(bucket, n)

proc replaceNode*(r: var RoutingTable, n: DiscoveryNode) =
  ## Replace node `n` with last entry in the replacement cache. If there are
  ## no entries in the replacement cache, node `n` will simply be removed.
  # Note: Kademlia paper recommends here to not remove nodes if there are no
  # replacements. However, that would require a bit more complexity in the
  # revalidation as you don't want to try pinging that node all the time.
  let b = r.bucketForNode(n.id)
  let removed = b.remove(n).valueOr:
    return
  ipLimitDec(r, b, removed)

  if b.replacementCache.len > 0:
    # Nodes in the replacement cache are already included in the ip limits.
    b.add(b.replacementCache[high(b.replacementCache)])
    b.replacementCache.delete(high(b.replacementCache))

func getNode*(r: RoutingTable, id: NodeId): Opt[DiscoveryNode] =
  ## Get the `DiscoveryNode` with `id` as `NodeId` from the routing table.
  ## If no node with provided node id can be found,`none` is returned .
  let b = r.bucketForNode(id)
  for n in b.nodes:
    if n.id == id:
      return Opt.some(n)

func contains*(r: RoutingTable, n: DiscoveryNode): bool = n in r.bucketForNode(n.id)
  # Check if the routing table contains node `n`.

func bucketsByDistanceTo(r: RoutingTable, id: NodeId): seq[KBucket] =
  sortedByIt(r.buckets, distance(it.midpoint, id))

func nodesByDistanceTo(r: RoutingTable, k: KBucket, id: NodeId): seq[DiscoveryNode] =
  sortedByIt(k.nodes, distance(it.id, id))

func neighbours*(
    r: RoutingTable,
    id: NodeId,
    k: int = BUCKET_SIZE,
    seenOnly = false,
    filterPred: proc(nodeId: NodeId): bool {.closure.} = nil,
): seq[DiscoveryNode] {.effectsOf: filterPred.} =
  ## Return up to k neighbours of the given node id.
  ## When seenOnly is set to true, only nodes that have been contacted
  ## previously successfully will be selected.
  result = newSeqOfCap[DiscoveryNode](k * 2)
  block addNodes:
    for bucket in r.bucketsByDistanceTo(id):
      for n in r.nodesByDistanceTo(bucket, id):
        # Only provide actively seen nodes when `seenOnly` set.
        if (not seenOnly or n.seen) and (filterPred == nil or filterPred(n.id)):
          result.add(n)
          if result.len == k * 2:
            break addNodes

  # TODO: is this sort still needed? Can we get nodes closer from the "next"
  # bucket?
  result = sortedByIt(result, distance(it.id, id))
  if result.len > k:
    result.setLen(k)

func neighboursAtDistance*(r: RoutingTable, distance: uint16,
    k: int = BUCKET_SIZE, seenOnly = false): seq[DiscoveryNode] =
  ## Return up to k nodes at the given logarithmic distance from the local node.
  if distance == 0 or distance > ID_SIZE or k <= 0:
    return @[]

  let
    bit = 1.u256 shl (distance.int - 1) # the highest bit that differs
    lowBits = bit - 1.u256 # all bits below it, free to take any value
    rangeStart = (r.localId xor bit) and not lowBits # lowest id in the range
    rangeEnd = rangeStart or lowBits # highest id in the range

  # First bucket that overlaps the range, i.e. the one holding `rangeStart`.
  var i = lowerBound(r.buckets, rangeStart) do(a: KBucket, b: NodeId) -> int:
    cmp(a.iend, b)
  var res: seq[DiscoveryNode]
  while i < r.buckets.len and r.buckets[i].istart <= rangeEnd:
    for n in r.buckets[i].nodes:
      # The range check only filters in the bucket holding the local id, as
      # that bucket covers several distances.
      if (not seenOnly or n.seen) and n.id >= rangeStart and n.id <= rangeEnd:
        res.add(n)
        if res.len >= k:
          return res
    inc i
  res

func neighboursAtDistances*(r: RoutingTable, distances: seq[uint16],
    k: int = BUCKET_SIZE, seenOnly = false): seq[DiscoveryNode] =
  ## Return up to k nodes at the given logarithmic distances from the local
  ## node. The distances are served in the given order, so the nodes at an
  ## earlier distance take precedence. A repeated distance is served once.
  var
    served: array[ID_SIZE + 1, bool]
    res: seq[DiscoveryNode]
  for d in distances:
    if res.len >= k:
      break
    if d > ID_SIZE or served[d]:
      continue
    served[d] = true
    res.add(r.neighboursAtDistance(d, k - res.len, seenOnly))
  res

func len*(r: RoutingTable): int =
  for b in r.buckets: result += b.len

func moveRight[T](arr: var openArray[T], a, b: int) =
  ## In `arr` move elements in range [a, b] right by 1.
  var t: T
  when declared(shallowCopy):
    shallowCopy(t, arr[b + 1])
    for i in countdown(b, a):
      shallowCopy(arr[i + 1], arr[i])
    shallowCopy(arr[a], t)
  else:
    t = move arr[b + 1]
    for i in countdown(b, a):
      arr[i + 1] = move arr[i]
    arr[a] = move t

proc setJustSeen*(r: RoutingTable, n: DiscoveryNode) =
  ## Move `n` to the head (most recently seen) of its bucket.
  ## If `n` is not in the routing table, do nothing.
  let b = r.bucketForNode(n.id)
  let idx = b.nodes.find(n)
  if idx >= 0:
    if idx != 0:
      b.nodes.moveRight(0, idx - 1)

    if not b.nodes[0].seen:
      b.nodes[0].seen = true
      routing_table_nodes.inc(labelValues = ["seen"])

func nodeToRevalidate*(r: RoutingTable): DiscoveryNode =
  ## Return a node to revalidate. The least recently seen node from a random
  ## bucket is selected.
  var buckets = r.buckets
  r.rng[].shuffle(buckets)
  # TODO: Should we prioritize less-recently-updated buckets instead? Could
  # store a `now` Moment at setJustSeen or at revalidate per bucket.
  for b in buckets:
    if b.len > 0:
      return b.nodes[^1]

proc randomNodes*(r: RoutingTable, maxAmount: int,
    pred: proc(x: DiscoveryNode): bool {.raises: [], gcsafe, noSideEffect.} = nil):
    seq[DiscoveryNode] =
  ## Get a `maxAmount` of random nodes from the routing table with the `pred`
  ## predicate function applied as filter on the nodes selected.
  var maxAmount = maxAmount
  let sz = r.len
  if maxAmount > sz:
    debug  "Less peers in routing table than maximum requested",
      requested = maxAmount, present = sz
    maxAmount = sz

  result = newSeqOfCap[DiscoveryNode](maxAmount)
  var seen = HashSet[DiscoveryNode]()

  # This is a rather inefficient way of randomizing nodes from all buckets, but even if we
  # iterate over all nodes in the routing table, the time it takes would still be
  # insignificant compared to the time it takes for the network roundtrips when connecting
  # to nodes.
  # However, "time it takes" might not be relevant, as there might be no point
  # in providing more `randomNodes` as the routing table might not have anything
  # new to provide. And there is no way for the calling code to know this. So
  # while it will take less total time compared to e.g. an (async)
  # randomLookup, the time might be wasted as all nodes are possibly seen
  # already.
  # We check against the number of nodes to avoid an infinite loop in case of a filter.
  while len(result) < maxAmount and len(seen) < sz:
    let bucket = r.rng[].sample(r.buckets)
    if bucket.nodes.len != 0:
      let node = r.rng[].sample(bucket.nodes)
      if node notin seen:
        seen.incl(node)
        if pred.isNil() or node.pred:
          result.add(node)

# Deprecated API, kept for backwards compatibility only. Not used internally anymore.

func init*(T: type RoutingTable, localNode: DiscoveryNode,
    bitsPerHop = DefaultBitsPerHop,
    ipLimits = DefaultTableIpLimits, rng: ref HmacDrbgContext): T
    {.deprecated: "Use RoutingTable.init with the local node id".} =
  RoutingTable.init(localNode.id, bitsPerHop, ipLimits, rng)
