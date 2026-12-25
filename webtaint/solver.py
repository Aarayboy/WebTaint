"""通用的前向数据流求解器（工单算法）。

本模块不了解污点，只要求调用者提供转移函数和条件细化函数，
并要求抽象状态支持 ``join`` 和 ``==``。
"""

from __future__ import annotations

import heapq
from collections.abc import Callable
from typing import Protocol, TypeVar

from .cfg import CFG, Cond, Node


class State(Protocol):
    def join(self, other): ...


S = TypeVar("S", bound=State)


def solve(
    cfg: CFG,
    initial: S,
    transfer: Callable[[Node, S], S],
    refine: Callable[[S, Cond], S],
) -> dict[int, S]:
    """返回每个可达结点的输入状态，即数据流方程的最小不动点。

    终止性：状态格高度有限，``join`` 使每个结点的输入状态只升不降，
    结点只在输入状态变化时重新加入工单，所以每个结点的处理次数有限。
    """
    order = cfg.reverse_postorder()
    in_states: dict[int, S] = {cfg.ENTRY: initial}
    # 按逆后序取结点：前驱尽量先于后继处理，减少重复计算。
    heap = [(order[cfg.ENTRY], cfg.ENTRY)]
    pending = {cfg.ENTRY}

    while heap:
        _, node_id = heapq.heappop(heap)
        pending.discard(node_id)
        node = cfg.nodes[node_id]
        out = transfer(node, in_states[node_id])
        for succ, cond in node.succs:
            incoming = refine(out, cond)
            old = in_states.get(succ)
            new = incoming if old is None else old.join(incoming)
            if old is None or new != old:
                in_states[succ] = new
                if succ not in pending:
                    pending.add(succ)
                    heapq.heappush(heap, (order[succ], succ))
    return in_states
