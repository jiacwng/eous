# Scores the functions of one file against the functions of stored files.

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

import numpy

from eous import _native, digest

MATCH = 50.0
FUNCTION_BYTES = _native.FUNCTION_BYTES


@dataclass(frozen=True)
class Table:
    lengths: numpy.ndarray
    cardinalities: numpy.ndarray
    sketches: bytes


@dataclass(frozen=True)
class Matched:
    files: numpy.ndarray
    best: numpy.ndarray
    holding: list[numpy.ndarray]
    closest: numpy.ndarray
    named: numpy.ndarray


def table(functions: Sequence[tuple[int, digest.Sketch]]) -> Table:
    sketches = [sketch for _, sketch in functions]
    return Table(
        numpy.array([length for length, _ in functions], dtype=numpy.float64),
        digest.cardinalities(sketches),
        digest.pack(sketches),
    )


def scores(stored: Table, sketch: bytes, cardinality: float) -> numpy.ndarray:
    agreed = digest.agreement(stored.sketches, sketch)
    return digest.similarity(agreed, stored.cardinalities, cardinality)


# MCRIT's convention. Each function takes its best match in the other file, a match counts
# from a score of 50, and the matched bytes, weighted by that score, are a share of the
# function bytes of both files. `starts` is where each stored file begins in `stored`, and
# `names` lists the stored functions that carry a name.
def match(query: Table, stored: Table, starts: numpy.ndarray, names: numpy.ndarray) -> Matched:
    forward = numpy.zeros(len(starts), dtype=numpy.float64)
    peaks = numpy.empty(len(query.lengths), dtype=numpy.float64)
    holding: list[numpy.ndarray] = []
    closest = numpy.empty(len(query.lengths), dtype=numpy.intp)
    named = numpy.full(len(query.lengths), -1, dtype=numpy.intp)
    in_query = numpy.zeros(len(stored.lengths), dtype=numpy.float64)

    for row, cardinality in enumerate(query.cardinalities):
        first = row * digest.SKETCH_BYTES
        scored = scores(stored, query.sketches[first : first + digest.SKETCH_BYTES], cardinality)
        in_file = numpy.maximum.reduceat(scored, starts)
        forward += query.lengths[row] * _gain(in_file)
        holding.append(numpy.flatnonzero(in_file >= MATCH))
        closest[row] = scored.argmax()
        peaks[row] = scored[closest[row]]
        numpy.maximum(in_query, scored, out=in_query)
        if names.size:
            best = names[scored[names].argmax()]
            if scored[best] >= MATCH:
                named[row] = best

    back = numpy.add.reduceat(stored.lengths * _gain(in_query), starts)
    both = query.lengths.sum() + numpy.add.reduceat(stored.lengths, starts)
    return Matched((forward + back) * 100 / both, peaks, holding, closest, named)


def _gain(scored: numpy.ndarray) -> numpy.ndarray:
    return numpy.where(scored >= MATCH, scored / 100, 0.0)
