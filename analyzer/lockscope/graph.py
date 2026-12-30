"""Blocking graph, chains, roots, Tarjan cycles, and DOT export (ARCHITECTURE.md §12, T3-04)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, Optional, Union

from lockscope.config import AnalyzerConfig
from lockscope.merge import MergedTrace, cap_certainty
from lockscope.model import (
    Certainty,
    ConnKey,
    Edge,
    EvRef,
    Interval,
    OsHolder,
    WalSlot,
)
from lockscope.waits import ReplayResult

NodeId = Union[ConnKey, OsHolder]
SQLITE_BUSY_SNAPSHOT = 517


def node_key_str(node: NodeId) -> str:
    """Stable string identifier for a ConnKey or OsHolder."""
    if isinstance(node, OsHolder):
        return f"os:{node.pid}"
    return f"{node[0]}#{node[1]}"


@dataclass(slots=True)
class InvalidationEvent:
    """Detected WAL stale-snapshot upgrade pattern (ARCHITECTURE.md §5.2, §13 R3)."""

    victim: ConnKey
    invalidator: ConnKey
    db_id: str
    read_slot: int
    read_start_ns: int
    write_acq: Interval
    write_rel: Interval
    invalidator_write: Interval
    app_error_ref: Optional[EvRef] = None
    peek_corroborated: bool = False
    evidence: list[EvRef] = field(default_factory=list)


@dataclass(slots=True)
class Chain:
    """A blocking chain from a waiter to a root blocker."""

    at_ns: int
    root: NodeId
    path: list[NodeId]  # [waiter, ..., root]
    certainty: Certainty
    db_id: str = ""


@dataclass(slots=True)
class Cycle:
    """A strongly connected component of size > 1 in the blocking graph."""

    nodes: list[NodeId]
    at_ns: int
    verdict: Literal["deadlock_avoided_by_sqlite", "potential_livelock"]
    db_id: str = ""
    evidence: list[EvRef] = field(default_factory=list)


@dataclass(slots=True)
class BlockingGraph:
    """Complete blocking graph, invalidations, chains, roots, and cycles."""

    edges: list[Edge] = field(default_factory=list)
    invalidations: list[InvalidationEvent] = field(default_factory=list)
    chains: list[Chain] = field(default_factory=list)
    cycles: list[Cycle] = field(default_factory=list)
    root_blockers: list[NodeId] = field(default_factory=list)


def detect_wal_stale_snapshots(
    merged: MergedTrace,
    config: Optional[AnalyzerConfig] = None,
) -> list[InvalidationEvent]:
    """Detect WAL stale-snapshot upgrades: READ(k) + concurrent WRITE by other + quick WRITE acq/rel."""
    cfg = config or AnalyzerConfig()
    trace = merged.trace
    rel_limit_ns = int(cfg.snapshot_release_ms * 1_000_000)

    # Track per (db_id, conn): active READ(k) -> (slot, start_ns, ev_ref, i_change_at_read)
    active_reads: dict[tuple[str, ConnKey], tuple[int, int, EvRef, Optional[int]]] = {}
    # Track per (db_id, conn): active WRITE -> (acq_iv, acq_ref)
    active_writes: dict[tuple[str, ConnKey], tuple[Interval, EvRef]] = {}
    # Completed WRITE cycles per db_id: (conn, acq_iv, rel_iv, acq_ref, rel_ref)
    completed_writes: dict[str, list[tuple[ConnKey, Interval, Interval, EvRef, EvRef]]] = {}
    # Latest wal_peek i_change per db_id
    latest_ichange: dict[str, int] = {}

    # Candidate invalidations waiting for optional app_error 517 corroboration
    candidates: list[InvalidationEvent] = []
    # Index recent candidates by victim ConnKey for app_error matching
    recent_by_victim: dict[ConnKey, list[InvalidationEvent]] = {}

    for ev in merged.events:
        if not ev.p:
            continue
        raw = ev.raw
        t = ev.t
        proc_id = ev.p
        file_no = int(raw.get("file_no", 0))
        db_no = int(raw.get("db_no", 0))
        conn_no = trace.resolve_conn_no(proc_id, int(raw.get("conn_no", 0)), file_no)
        db_id = trace.resolve_db_id(proc_id, db_no, file_no)
        conn: ConnKey = (proc_id, conn_no)

        if t == "wal_peek" and db_id is not None and not raw.get("torn"):
            latest_ichange[db_id] = int(raw.get("i_change", 0))

        elif t == "app_error" and conn_no > 0:
            rc = int(raw.get("rc", 0))
            rcx = int(raw.get("rcx", rc))
            if rcx == SQLITE_BUSY_SNAPSHOT or (rc & 0xFF) == 5:
                for cand in reversed(recent_by_victim.get(conn, [])):
                    if ev.ts >= cand.write_rel.start_ns and (ev.ts - cand.write_rel.end_ns) <= max(rel_limit_ns * 4, 200_000_000):
                        if rcx == SQLITE_BUSY_SNAPSHOT or cand.app_error_ref is None:
                            cand.app_error_ref = ev.ref
                            if ev.ref not in cand.evidence:
                                cand.evidence.append(ev.ref)
                            break

        elif t == "shm_lock" and db_id is not None and raw.get("ok"):
            off = int(raw["off"])
            n = int(raw["n"])
            fl = frozenset(raw["fl"])
            is_lock = "LOCK" in fl
            is_excl = "EXCLUSIVE" in fl
            key = (db_id, conn)

            # Track READ(0..4) shared locks
            if not is_excl:
                for slot in range(off, off + n):
                    if WalSlot.READ0 <= slot <= WalSlot.READ4:
                        if is_lock:
                            active_reads[key] = (slot, ev.te, ev.ref, latest_ichange.get(db_id))
                        else:
                            cur = active_reads.get(key)
                            if cur is not None and cur[0] == slot:
                                active_reads.pop(key, None)

            # Track WRITE (slot 0) exclusive locks
            if is_excl and off == WalSlot.WRITE and n >= 1:
                if is_lock:
                    active_writes[key] = (ev.interval, ev.ref)
                else:
                    w_info = active_writes.pop(key, None)
                    if w_info is not None:
                        acq_iv, acq_ref = w_info
                        rel_iv = ev.interval
                        rel_ref = ev.ref
                        hold_ns = max(0, rel_iv.end_ns - acq_iv.start_ns)

                        # Check if this conn also holds READ(k) and released WRITE quickly
                        read_info = active_reads.get(key)
                        matched_invalidator = False
                        if read_info is not None and hold_ns <= rel_limit_ns:
                            r_slot, r_start_ns, r_ref, r_ichange = read_info
                            # Find another connection's WRITE cycle completed in (r_start_ns, acq_iv.end_ns)
                            for w_conn, w_acq, w_rel, w_acq_ref, w_rel_ref in reversed(
                                completed_writes.get(db_id, [])
                            ):
                                if w_conn == conn:
                                    continue
                                if w_rel.end_ns > r_start_ns and w_acq.start_ns <= acq_iv.end_ns:
                                    cur_ic = latest_ichange.get(db_id)
                                    peek_ok = (
                                        r_ichange is not None
                                        and cur_ic is not None
                                        and cur_ic != r_ichange
                                    )
                                    inv = InvalidationEvent(
                                        victim=conn,
                                        invalidator=w_conn,
                                        db_id=db_id,
                                        read_slot=r_slot,
                                        read_start_ns=r_start_ns,
                                        write_acq=acq_iv,
                                        write_rel=rel_iv,
                                        invalidator_write=Interval(w_acq.start_ns, w_rel.end_ns),
                                        peek_corroborated=peek_ok,
                                        evidence=[r_ref, w_acq_ref, w_rel_ref, acq_ref, rel_ref],
                                    )
                                    candidates.append(inv)
                                    recent_by_victim.setdefault(conn, []).append(inv)
                                    matched_invalidator = True
                                    break

                        if not matched_invalidator:
                            completed_writes.setdefault(db_id, []).append(
                                (conn, acq_iv, rel_iv, acq_ref, rel_ref)
                            )

    return candidates


def _tarjan_scc(nodes: list[NodeId], adj: dict[NodeId, list[NodeId]]) -> list[list[NodeId]]:
    """Standard iterative-safe Tarjan strongly connected components algorithm."""
    index_counter = 0
    indices: dict[NodeId, int] = {}
    lowlink: dict[NodeId, int] = {}
    on_stack: set[NodeId] = set()
    stack: list[NodeId] = []
    sccs: list[list[NodeId]] = []

    def strongconnect(v: NodeId) -> None:
        nonlocal index_counter
        indices[v] = index_counter
        lowlink[v] = index_counter
        index_counter += 1
        stack.append(v)
        on_stack.add(v)

        for w in adj.get(v, ()):
            if w not in indices:
                strongconnect(w)
                if lowlink[w] < lowlink[v]:
                    lowlink[v] = lowlink[w]
            elif w in on_stack:
                if indices[w] < lowlink[v]:
                    lowlink[v] = indices[w]

        if lowlink[v] == indices[v]:
            comp: list[NodeId] = []
            while True:
                w = stack.pop()
                on_stack.discard(w)
                comp.append(w)
                if w == v:
                    break
            sccs.append(comp)

    for n in nodes:
        if n not in indices:
            strongconnect(n)
    return sccs


def build_blocking_graph(
    merged: MergedTrace,
    replay: ReplayResult,
    config: Optional[AnalyzerConfig] = None,
) -> BlockingGraph:
    """Construct waiter->holder edges, roots, chains, and cycles from replay results."""
    cfg = config or AnalyzerConfig()
    graph = BlockingGraph()

    # Track waiters that returned BUSY without any xSleep (for deadlock_avoided_by_sqlite)
    zero_sleep_waiters: set[ConnKey] = set()

    # 1. Build blocked_by edges from non-probe waits
    for w in replay.waits:
        if w.intent == "probe":
            continue
        if len(w.sleeps) == 0:
            zero_sleep_waiters.add(w.waiter)
        wait_end_ns = w.end.end_ns if w.end is not None else w.first_fail.end_ns
        for b in w.blockers:
            iv = Interval(
                min(w.first_fail.start_ns, b.overlap.start_ns),
                max(wait_end_ns, b.overlap.end_ns),
            )
            ev_refs = list(w.attempts[:1]) + [r for r in b.evidence if r not in w.attempts[:1]]
            graph.edges.append(
                Edge(
                    waiter=w.waiter,
                    holder=b.holder,
                    db_id=w.db_id,
                    resource=w.resource,
                    kind="blocked_by",
                    interval=iv,
                    certainty=b.certainty,
                    evidence=ev_refs,
                )
            )

    # 2. Detect WAL stale-snapshot invalidations and add invalidated_by edges
    graph.invalidations = detect_wal_stale_snapshots(merged, cfg)
    for inv in graph.invalidations:
        cert: Certainty = "exact" if (inv.app_error_ref or inv.peek_corroborated) else "probable"
        graph.edges.append(
            Edge(
                waiter=inv.victim,
                holder=inv.invalidator,
                db_id=inv.db_id,
                resource="WAL:WRITE",
                kind="invalidated_by",
                interval=Interval(inv.write_acq.start_ns, inv.write_rel.end_ns),
                certainty=cert,
                evidence=list(inv.evidence),
            )
        )

    # 3. Snapshot analysis on blocked_by edges
    blocked_edges = [e for e in graph.edges if e.kind == "blocked_by"]
    if not blocked_edges:
        return graph

    # Collect snapshot timestamps: start and midpoint of every blocked_by edge
    snap_times: set[int] = set()
    for e in blocked_edges:
        snap_times.add(e.interval.start_ns)
        snap_times.add((e.interval.start_ns + e.interval.end_ns) // 2)

    seen_chains: dict[tuple[str, tuple[str, ...]], Chain] = {}
    seen_cycles: dict[frozenset[str], Cycle] = {}
    root_set: dict[str, NodeId] = {}

    for t in sorted(snap_times):
        active = [e for e in blocked_edges if e.interval.start_ns <= t <= e.interval.end_ns]
        if not active:
            continue

        out_edges: dict[NodeId, list[Edge]] = {}
        in_edges: dict[NodeId, list[Edge]] = {}
        all_nodes_map: dict[str, NodeId] = {}

        for e in active:
            out_edges.setdefault(e.waiter, []).append(e)
            in_edges.setdefault(e.holder, []).append(e)
            all_nodes_map[node_key_str(e.waiter)] = e.waiter
            all_nodes_map[node_key_str(e.holder)] = e.holder

        # Roots at t: holders with in-edges and no concurrent out-edges
        for holder in in_edges:
            if holder not in out_edges:
                root_set[node_key_str(holder)] = holder

        # Enumerate chains via DFS with visited set (handles fan-in and multi-hop)
        def dfs(curr: NodeId, path: list[NodeId], visited: set[str], cert: Certainty, db_id: str) -> None:
            outs = out_edges.get(curr, [])
            if not outs:
                if len(path) >= 2:
                    root = path[-1]
                    ckey = (node_key_str(root), tuple(node_key_str(n) for n in path))
                    if ckey not in seen_chains:
                        seen_chains[ckey] = Chain(
                            at_ns=t,
                            root=root,
                            path=list(path),
                            certainty=cert,
                            db_id=db_id,
                        )
                return
            for edge in sorted(outs, key=lambda x: node_key_str(x.holder)):
                hk = node_key_str(edge.holder)
                if hk in visited:
                    continue
                next_cert = cap_certainty(cert, edge.certainty)
                visited.add(hk)
                path.append(edge.holder)
                dfs(edge.holder, path, visited, next_cert, db_id or edge.db_id)
                path.pop()
                visited.discard(hk)

        for waiter in sorted(out_edges.keys(), key=node_key_str):
            wk = node_key_str(waiter)
            dfs(waiter, [waiter], {wk}, "exact", "")

        # Tarjan SCC cycle detection at snapshot t
        sorted_nodes = [all_nodes_map[k] for k in sorted(all_nodes_map)]
        adj: dict[NodeId, list[NodeId]] = {
            u: [e.holder for e in out_edges.get(u, ())] for u in sorted_nodes
        }
        for comp in _tarjan_scc(sorted_nodes, adj):
            if len(comp) > 1:
                comp_sorted = sorted(comp, key=node_key_str)
                ckey_set = frozenset(node_key_str(n) for n in comp_sorted)
                if ckey_set in seen_cycles:
                    continue
                avoided = any(
                    not isinstance(n, OsHolder) and n in zero_sleep_waiters for n in comp_sorted
                )
                verdict: Literal["deadlock_avoided_by_sqlite", "potential_livelock"] = (
                    "deadlock_avoided_by_sqlite" if avoided else "potential_livelock"
                )
                ev_refs: list[EvRef] = []
                cyc_db = ""
                for e in active:
                    if node_key_str(e.waiter) in ckey_set and node_key_str(e.holder) in ckey_set:
                        cyc_db = cyc_db or e.db_id
                        for r in e.evidence:
                            if r not in ev_refs:
                                ev_refs.append(r)
                seen_cycles[ckey_set] = Cycle(
                    nodes=comp_sorted,
                    at_ns=t,
                    verdict=verdict,
                    db_id=cyc_db,
                    evidence=ev_refs,
                )

    graph.root_blockers = [root_set[k] for k in sorted(root_set)]
    graph.chains = sorted(seen_chains.values(), key=lambda c: (c.at_ns, -len(c.path), node_key_str(c.root)))
    graph.cycles = sorted(seen_cycles.values(), key=lambda c: c.at_ns)
    return graph


def export_dot(
    graph: BlockingGraph,
    *,
    conn_tags: Optional[dict[ConnKey, str]] = None,
) -> str:
    """Export the blocking graph in Graphviz DOT format."""
    tags = conn_tags or {}
    lines: list[str] = ["digraph LockScope {", "  rankdir=LR;"]
    nodes: dict[str, NodeId] = {}
    for e in graph.edges:
        nodes[node_key_str(e.waiter)] = e.waiter
        nodes[node_key_str(e.holder)] = e.holder

    root_keys = {node_key_str(r) for r in graph.root_blockers}
    for key in sorted(nodes):
        node = nodes[key]
        if isinstance(node, OsHolder):
            lbl = f"os:{node.pid} ({node.comm})" if node.comm else f"os:{node.pid}"
            shape = "octagon"
        else:
            tag = tags.get(node, "")
            lbl = f"{key}\\n({tag})" if tag else key
            shape = "doublecircle" if key in root_keys else "box"
        lines.append(f'  "{key}" [label="{lbl}", shape={shape}];')

    for e in graph.edges:
        w = node_key_str(e.waiter)
        h = node_key_str(e.holder)
        style = "dashed" if e.kind == "invalidated_by" else "solid"
        lbl = f"{e.resource} [{e.certainty}]"
        lines.append(f'  "{w}" -> "{h}" [label="{lbl}", style={style}];')

    lines.append("}")
    return "\n".join(lines) + "\n"
