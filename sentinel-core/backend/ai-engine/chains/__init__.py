"""Attack chains: causal correlation of host exec events.

``graph``   rebuilds process lineage from exec events.
``signals`` maps one command to weighted ATT&CK techniques.
``engine``  groups signals into chains and decides when one is worth opening.
``cuts``    computes what stopping each process would have prevented.

Everything here is deterministic and free of I/O. Results are advisory.
"""

from chains.engine import Chain, ChainEngine
from chains.graph import ProcessGraph
from chains.signals import Signal, tag_event

__all__ = ["Chain", "ChainEngine", "ProcessGraph", "Signal", "tag_event"]
