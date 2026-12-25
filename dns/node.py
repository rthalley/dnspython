# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

# Copyright (C) 2001-2017 Nominum, Inc.
#
# Permission to use, copy, modify, and distribute this software and its
# documentation for any purpose with or without fee is hereby granted,
# provided that the above copyright notice and this permission notice
# appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND NOMINUM DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL NOMINUM BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
# OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

"""DNS nodes.  A node is a set of rdatasets."""

import bisect
import dataclasses
import enum
import io
from typing import Any, cast

import dns.immutable
import dns.name
import dns.rdataclass
import dns.rdataset
import dns.rdatatype
import dns.rrset

_cname_types = {
    dns.rdatatype.CNAME,
}

# "neutral" types can coexist with a CNAME and thus are not "other data"
_neutral_types = {
    dns.rdatatype.NSEC,  # RFC 4035 section 2.5
    dns.rdatatype.NSEC3,  # This is not likely to happen, but not impossible!
    dns.rdatatype.KEY,  # RFC 4035 section 2.5, RFC 3007
}


def _matches_type_or_its_signature(rdtypes, rdtype, covers):
    return rdtype in rdtypes or (rdtype == dns.rdatatype.RRSIG and covers in rdtypes)


@dataclasses.dataclass(frozen=True)
class NodeStyle(dns.rdataset.RdatasetStyle):
    """Node text styles.

    A ``NodeStyle`` is also a :py:class:`dns.name.NameStyle` and a
    :py:class:`dns.rdata.RdataStyle`, and a :py:class:`dns.rdataset.RdatasetStyle`.
    See those classes for a description of their options.

    There are currently no node-specific style options, but if that changes they
    will be documented here.
    """


@enum.unique
class NodeKind(enum.Enum):
    """Rdatasets in nodes"""

    #: Has rdatasets not compatible with CNAME
    REGULAR = 0  # a.k.a "other data"
    #: Has rdatasets compatible with CNAME, but no CNAME
    NEUTRAL = 1
    #: Has a CNAME or RRSIG(CNAME)
    CNAME = 2

    @classmethod
    def classify(
        cls, rdtype: dns.rdatatype.RdataType, covers: dns.rdatatype.RdataType
    ) -> "NodeKind":
        if _matches_type_or_its_signature(_cname_types, rdtype, covers):
            return NodeKind.CNAME
        elif _matches_type_or_its_signature(_neutral_types, rdtype, covers):
            return NodeKind.NEUTRAL
        else:
            return NodeKind.REGULAR

    @classmethod
    def classify_rdataset(cls, rdataset: dns.rdataset.Rdataset) -> "NodeKind":
        return cls.classify(rdataset.rdtype, rdataset.covers)


# A node with fewer rdatasets than this does not keep an index of them, as
# scanning a short list is about as fast as looking it up, and most nodes are
# small, so an index for every node would greatly increase a zone's memory use.
_INDEX_THRESHOLD = 8

_signature_types = {
    dns.rdatatype.SIG,
    dns.rdatatype.RRSIG,
}


class _RdatasetIndex:
    """What an :py:class:`_RdatasetList` knows about its contents."""

    __slots__ = ["by_key", "kinds", "unsettled", "duplicates", "sequence", "next"]

    def __init__(self, rdatasets):
        # The first rdataset in the list for each (rdclass, rdtype, covers),
        # and its sequence number.
        self.by_key: dict = {}
        # How many rdatasets of each NodeKind are in by_key.
        self.kinds: dict = {}
        # Signature rdatasets which do not cover a type yet, and their sequence
        # numbers.  The covered type of such an rdataset is set when the first
        # rdata is added to it, which we are not told about, so they are not in
        # by_key or kinds until then.
        self.unsettled: list = []
        # Is there more than one rdataset with the same key?  A Node never does
        # this itself, but someone changing the list directly could.
        self.duplicates = False
        # The sequence number of each rdataset in the list, in list order.
        # Sequence numbers only increase, so this is sorted and the position of
        # an rdataset can be found by bisection instead of by comparing it with
        # the other rdatasets.
        self.sequence: list[int] = []
        self.next = 0
        for rds in rdatasets:
            self.add(rds)

    def add(self, rds) -> None:
        """Note that *rds* has been appended to the list."""
        sequence = self.next
        self.next += 1
        self.sequence.append(sequence)
        self._add(rds, sequence)

    def _add(self, rds, sequence: int) -> None:
        if rds.rdtype in _signature_types and rds.covers == dns.rdatatype.NONE:
            self.unsettled.append((rds, sequence))
            return
        # The first matching rdataset in the list is the one found, just as
        # with a linear scan.
        key = (rds.rdclass, rds.rdtype, rds.covers)
        if self.by_key.setdefault(key, (rds, sequence))[0] is not rds:
            self.duplicates = True
        kind = NodeKind.classify_rdataset(rds)
        self.kinds[kind] = self.kinds.get(kind, 0) + 1

    def settled(self) -> bool:
        """Move rdatasets which now cover a type into the index.  Returns
        ``False`` if this cannot be done while keeping the list's order, in
        which case the index must be rebuilt."""
        unsettled = self.unsettled
        if unsettled:
            for rds, _ in unsettled:
                if rds.covers != dns.rdatatype.NONE:
                    break
            else:
                return True
            self.unsettled = []
            for rds, sequence in unsettled:
                self._add(rds, sequence)
            if self.duplicates:
                return False
        return True


class _RdatasetList(list):
    """The list of rdatasets at a node, with an index.

    This is an ordinary list, and code which reads or changes ``Node.rdatasets``
    directly keeps working.  It also maintains an index of the rdatasets by
    ``(rdclass, rdtype, covers)`` and a count of the rdatasets of each
    :py:class:`NodeKind`, so a node with many rdatasets does not have to be
    scanned for every lookup or append.

    Appending and extending keep the index current, as does removing an
    rdataset the index refers to.  Any other change simply discards the index,
    and it is rebuilt when next needed.  A list with fewer than
    ``_INDEX_THRESHOLD`` rdatasets is not indexed unless it was larger
    before, and is simply scanned.
    """

    # There is one of these at every node, so do not give each a __dict__.
    # (A plain list, which this used to be, has no __dict__ either.)
    __slots__ = ["_rdataset_index"]

    def __init__(self, *args):
        super().__init__(*args)
        self._rdataset_index: _RdatasetIndex | None = None

    def _get_index(self) -> _RdatasetIndex | None:
        index = self._rdataset_index
        if index is None and len(self) < _INDEX_THRESHOLD:
            return None
        if index is None or not index.settled():
            # Build the index completely before storing it, so a concurrent
            # reader never sees a partial one.
            index = _RdatasetIndex(self)
            self._rdataset_index = index
        return index

    def find(self, rdclass, rdtype, covers):
        """Return the first rdataset matching *rdclass*, *rdtype*, and *covers*,
        or ``None``."""
        index = self._get_index()
        if (
            index is None
            or index.duplicates
            or (index.unsettled and rdtype in _signature_types)
        ):
            # The index cannot say which match is first in these (unusual)
            # cases, so scan.
            for rds in self:
                if rds.match(rdclass, rdtype, covers):
                    return rds
            return None
        found = index.by_key.get((rdclass, rdtype, covers))
        if found is None:
            return None
        return found[0]

    def has_kind(self, kind: NodeKind) -> bool:
        """Is there an rdataset of the specified kind in the list?"""
        index = self._get_index()
        if index is None:
            return any(NodeKind.classify_rdataset(rds) == kind for rds in self)
        if index.kinds.get(kind, 0) > 0:
            return True
        for rds, _ in index.unsettled:
            if NodeKind.classify_rdataset(rds) == kind:
                return True
        return False

    def append(self, rds) -> None:
        super().append(rds)
        index = self._rdataset_index
        if index is not None:
            try:
                index.add(rds)
            except Exception:
                # Not an rdataset; whoever is doing this is on their own, but
                # do not make it fail here.
                self._rdataset_index = None

    def extend(self, iterable) -> None:
        if self._rdataset_index is None:
            super().extend(iterable)
        else:
            for rds in tuple(iterable):
                self.append(rds)

    def remove(self, value) -> None:
        index = self._rdataset_index
        if index is not None and not index.duplicates and not index.unsettled:
            try:
                key = (value.rdclass, value.rdtype, value.covers)
            except Exception:
                key = None
            found = index.by_key.get(key) if key is not None else None
            if found is not None and found[0] is value:
                # Anything equal to value has the same key, and value is the
                # only rdataset with that key, so value is what list.remove()
                # would remove.  We know where it is without comparing it to
                # the rdatasets before it, which matters when rdatasets of a
                # node with many of them are replaced again and again.
                i = bisect.bisect_left(index.sequence, found[1])
                if i < len(self) and self[i] is value:
                    super().__delitem__(i)
                    del index.sequence[i]
                    del index.by_key[key]
                    index.kinds[NodeKind.classify_rdataset(value)] -= 1
                    return
        self._rdataset_index = None
        super().remove(value)

    # All other ways of changing a list discard the index.

    def insert(self, *args, **kwargs):
        self._rdataset_index = None
        return super().insert(*args, **kwargs)

    def pop(self, *args, **kwargs):
        self._rdataset_index = None
        return super().pop(*args, **kwargs)

    def clear(self):
        self._rdataset_index = None
        return super().clear()

    def sort(self, *args, **kwargs):
        self._rdataset_index = None
        return super().sort(*args, **kwargs)

    def reverse(self):
        self._rdataset_index = None
        return super().reverse()

    def __setitem__(self, *args, **kwargs):
        self._rdataset_index = None
        return super().__setitem__(*args, **kwargs)

    def __delitem__(self, *args, **kwargs):
        self._rdataset_index = None
        return super().__delitem__(*args, **kwargs)

    def __iadd__(self, other):
        self._rdataset_index = None
        return super().__iadd__(other)

    def __imul__(self, other):
        self._rdataset_index = None
        return super().__imul__(other)

    def __reduce_ex__(self, protocol):
        # Pickle and copy as a plain list.  The index is not worth saving, and
        # nodes work with plain lists too.
        return (list, (list(self),))


class Node:
    """A Node is a set of rdatasets.

    A node is either a CNAME node or an "other data" node.  A CNAME
    node contains only CNAME, KEY, NSEC, and NSEC3 rdatasets along with their
    covering RRSIG rdatasets.  An "other data" node contains any
    rdataset other than a CNAME or RRSIG(CNAME) rdataset.  When
    changes are made to a node, the CNAME or "other data" state is
    always consistent with the update, i.e. the most recent change
    wins.  For example, if you have a node which contains a CNAME
    rdataset, and then add an MX rdataset to it, then the CNAME
    rdataset will be deleted.  Likewise if you have a node containing
    an MX rdataset and add a CNAME rdataset, the MX rdataset will be
    deleted.
    """

    __slots__ = ["rdatasets"]

    def __init__(self):
        # the set of rdatasets, represented as a list.
        # (The cast keeps the inferred type a plain list, as it always was;
        # _RdatasetList is an implementation detail.)
        self.rdatasets = cast(list, _RdatasetList())

    def __setstate__(self, state):
        # Used by pickle and copy.deepcopy().  Restoring the attributes here lets
        # the immutability decorator permit it for immutable subclasses.
        attributes, slots = state
        for name, value in {**(attributes or {}), **slots}.items():
            setattr(self, name, value)

    def to_text(
        self, name: dns.name.Name, style: NodeStyle | None = None, **kw: Any
    ) -> str:
        """Convert a node to text format.

        Each rdataset at the node is printed.  Any keyword arguments
        to this method are passed on to the rdataset's to_text() method.

        :param name: The owner name of the rdatasets.
        :type name: :py:class:`dns.name.Name`
        :param style: If specified, overrides the other parameters except
            *name*.
        :type style: :py:class:`dns.node.NodeStyle` or ``None``
        :rtype: str
        """
        if style is None:
            style = NodeStyle.from_keywords(kw)
        return self.to_styled_text(style, name)

    def to_styled_text(self, style: NodeStyle, name: dns.name.Name) -> str:
        """Convert a node to text format.

        Each rdataset at the node is printed.

        :param name: The owner name of the rdatasets.
        :type name: :py:class:`dns.name.Name`

        See the documentation for :py:class:`dns.node.NodeStyle` for a description
        of the style parameters.

        :rtype: str
        """

        s = io.StringIO()
        for rds in self.rdatasets:
            if len(rds) > 0:
                s.write(rds.to_styled_text(style, name))
                s.write("\n")
                if style.deduplicate_names and not style.first_name_is_duplicate:
                    style = style.replace(first_name_is_duplicate=True)
        return s.getvalue()[:-1]

    def __repr__(self):
        return "<DNS node " + str(id(self)) + ">"  # pragma: no cover

    def __eq__(self, other):
        #
        # This is inefficient.  Good thing we don't need to do it much.
        #
        for rd in self.rdatasets:
            if rd not in other.rdatasets:
                return False
        for rd in other.rdatasets:
            if rd not in self.rdatasets:
                return False
        return True

    def __ne__(self, other):
        return not self.__eq__(other)  # pragma: no cover

    def __len__(self):
        return len(self.rdatasets)

    def __iter__(self):
        return iter(self.rdatasets)

    def _append_rdataset(self, rdataset):
        """Append rdataset to the node with special handling for CNAME and
        other data conditions.

        Specifically, if the rdataset being appended has ``NodeKind.CNAME``,
        then all rdatasets other than KEY, NSEC, NSEC3, and their covering
        RRSIGs are deleted.  If the rdataset being appended has
        ``NodeKind.REGULAR`` then CNAME and RRSIG(CNAME) are deleted.
        """
        # Make having just one rdataset at the node fast.
        if len(self.rdatasets) > 0:
            kind = NodeKind.classify_rdataset(rdataset)
            if kind == NodeKind.CNAME:
                unwanted = NodeKind.REGULAR
            elif kind == NodeKind.REGULAR:
                unwanted = NodeKind.CNAME
            else:
                # The rdataset is NodeKind.NEUTRAL and we do not need to
                # edit self.rdatasets.
                unwanted = None
            # Only rebuild the list if there is something to delete, as
            # otherwise adding many rdatasets to one node is quadratic.
            if unwanted is not None and self._has_kind(unwanted):
                self.rdatasets = _RdatasetList(
                    rds
                    for rds in self.rdatasets
                    if NodeKind.classify_rdataset(rds) != unwanted
                )
            elif type(self.rdatasets) is list:
                # A plain list, e.g. from a node which was unpickled or copied.
                self.rdatasets = _RdatasetList(self.rdatasets)
        self.rdatasets.append(rdataset)

    def _has_kind(self, kind: NodeKind) -> bool:
        rdatasets = self.rdatasets
        if type(rdatasets) is _RdatasetList:
            return rdatasets.has_kind(kind)
        # Someone has assigned their own sequence to self.rdatasets.
        return any(NodeKind.classify_rdataset(rds) == kind for rds in rdatasets)

    def find_rdataset(
        self,
        rdclass: dns.rdataclass.RdataClass,
        rdtype: dns.rdatatype.RdataType,
        covers: dns.rdatatype.RdataType = dns.rdatatype.NONE,
        create: bool = False,
    ) -> dns.rdataset.Rdataset:
        """Find an rdataset matching the specified properties in the
        current node.

        :param rdclass: The class of the rdataset.
        :type rdclass: :py:class:`dns.rdataclass.RdataClass`
        :param rdtype: The type of the rdataset.
        :type rdtype: :py:class:`dns.rdatatype.RdataType`
        :param covers: The covered type.  Usually ``dns.rdatatype.NONE``, but
            for SIG/RRSIG the type being covered (e.g. A, NS, SOA).
        :type covers: :py:class:`dns.rdatatype.RdataType`
        :param create: If ``True``, create the rdataset if not found.
        :type create: bool
        :raises KeyError: If no matching rdataset exists and *create* is not
            ``True``.
        :rtype: :py:class:`dns.rdataset.Rdataset`
        """

        rdatasets = self.rdatasets
        if type(rdatasets) is _RdatasetList:
            rds = rdatasets.find(rdclass, rdtype, covers)
            if rds is not None:
                return rds
        else:
            # An immutable node's tuple, or a sequence someone has assigned to
            # self.rdatasets.
            for rds in rdatasets:
                if rds.match(rdclass, rdtype, covers):
                    return rds
        if not create:
            raise KeyError
        rds = dns.rdataset.Rdataset(rdclass, rdtype, covers)
        self._append_rdataset(rds)
        return rds

    def get_rdataset(
        self,
        rdclass: dns.rdataclass.RdataClass,
        rdtype: dns.rdatatype.RdataType,
        covers: dns.rdatatype.RdataType = dns.rdatatype.NONE,
        create: bool = False,
    ) -> dns.rdataset.Rdataset | None:
        """Get an rdataset matching the specified properties in the
        current node.

        None is returned if an rdataset of the specified type and
        class does not exist and *create* is not ``True``.

        :param rdclass: The class of the rdataset.
        :type rdclass: :py:class:`dns.rdataclass.RdataClass`
        :param rdtype: The type of the rdataset.
        :type rdtype: :py:class:`dns.rdatatype.RdataType`
        :param covers: The covered type (usually ``dns.rdatatype.NONE``).
        :type covers: :py:class:`dns.rdatatype.RdataType`
        :param create: If ``True``, create the rdataset if not found.
        :type create: bool
        :rtype: :py:class:`dns.rdataset.Rdataset` or ``None``
        """

        try:
            rds = self.find_rdataset(rdclass, rdtype, covers, create)
        except KeyError:
            rds = None
        return rds

    def delete_rdataset(
        self,
        rdclass: dns.rdataclass.RdataClass,
        rdtype: dns.rdatatype.RdataType,
        covers: dns.rdatatype.RdataType = dns.rdatatype.NONE,
    ) -> None:
        """Delete the rdataset matching the specified properties in the
        current node.

        If a matching rdataset does not exist, it is not an error.

        :param rdclass: The class of the rdataset.
        :type rdclass: :py:class:`dns.rdataclass.RdataClass`
        :param rdtype: The type of the rdataset.
        :type rdtype: :py:class:`dns.rdatatype.RdataType`
        :param covers: The covered type.
        :type covers: :py:class:`dns.rdatatype.RdataType`
        """

        rds = self.get_rdataset(rdclass, rdtype, covers)
        if rds is not None:
            self.rdatasets.remove(rds)

    def replace_rdataset(self, replacement: dns.rdataset.Rdataset) -> None:
        """Replace an rdataset.

        It is not an error if there is no rdataset matching *replacement*.

        Ownership of the *replacement* object is transferred to the node;
        in other words, this method does not store a copy of *replacement*
        at the node, it stores *replacement* itself.

        :param replacement: The replacement rdataset.
        :type replacement: :py:class:`dns.rdataset.Rdataset`
        :raises ValueError: If *replacement* is not a
            :py:class:`dns.rdataset.Rdataset`.
        """

        if not isinstance(replacement, dns.rdataset.Rdataset):
            raise ValueError("replacement is not an rdataset")  # pragma: no cover
        if isinstance(replacement, dns.rrset.RRset):
            # RRsets are not good replacements as the match() method
            # is not compatible.
            replacement = replacement.to_rdataset()
        self.delete_rdataset(
            replacement.rdclass, replacement.rdtype, replacement.covers
        )
        self._append_rdataset(replacement)

    def classify(self) -> NodeKind:
        """Classify a node.

        A node which contains a CNAME or RRSIG(CNAME) is a
        ``NodeKind.CNAME`` node.

        A node which contains only "neutral" types, i.e. types allowed to
        co-exist with a CNAME, is a ``NodeKind.NEUTRAL`` node.  The neutral
        types are NSEC, NSEC3, KEY, and their associated RRSIGS.  An empty node
        is also considered neutral.

        A node which contains some rdataset which is not a CNAME, RRSIG(CNAME),
        or a neutral type is a a ``NodeKind.REGULAR`` node.  Regular nodes are
        also commonly referred to as "other data".
        """
        for rdataset in self.rdatasets:
            kind = NodeKind.classify(rdataset.rdtype, rdataset.covers)
            if kind != NodeKind.NEUTRAL:
                return kind
        return NodeKind.NEUTRAL

    def is_immutable(self) -> bool:
        return False


@dns.immutable.immutable
class ImmutableNode(Node):
    def __init__(self, node):
        super().__init__()
        self.rdatasets = tuple(
            [dns.rdataset.ImmutableRdataset(rds) for rds in node.rdatasets]
        )

    def find_rdataset(
        self,
        rdclass: dns.rdataclass.RdataClass,
        rdtype: dns.rdatatype.RdataType,
        covers: dns.rdatatype.RdataType = dns.rdatatype.NONE,
        create: bool = False,
    ) -> dns.rdataset.Rdataset:
        if create:
            raise TypeError("immutable")
        return super().find_rdataset(rdclass, rdtype, covers, False)

    def get_rdataset(
        self,
        rdclass: dns.rdataclass.RdataClass,
        rdtype: dns.rdatatype.RdataType,
        covers: dns.rdatatype.RdataType = dns.rdatatype.NONE,
        create: bool = False,
    ) -> dns.rdataset.Rdataset | None:
        if create:
            raise TypeError("immutable")
        return super().get_rdataset(rdclass, rdtype, covers, False)

    def delete_rdataset(
        self,
        rdclass: dns.rdataclass.RdataClass,
        rdtype: dns.rdatatype.RdataType,
        covers: dns.rdatatype.RdataType = dns.rdatatype.NONE,
    ) -> None:
        raise TypeError("immutable")

    def replace_rdataset(self, replacement: dns.rdataset.Rdataset) -> None:
        raise TypeError("immutable")

    def is_immutable(self) -> bool:
        return True
