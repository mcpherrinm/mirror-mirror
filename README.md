# Mirror Mirror

> Mirror, Mirror, on the wall. 
>
> Who in Merkle Tree Certificates is the most updated of all?

Mirror Mirror is a pull-based mirror for Merkle Tree Certificates.

It maintains a tlog-mirror that is the union of its inputs, which can be other
mirrors or the issuer logs. In that way, a service that needs the log content
can be sure it has an up-to-date copy of the data without worrying about an
individual log or mirrors falling behind. It shares its own read traffic evenly
among its inputs.

It also supports pushing to other mirrors, to keep them up to date. Which set
of mirrors are pushed to is configurable, as well as an optional delay so we
only push to mirrors that have fallen behind.

```mermaid
stateDiagram
    Direction LR
    state Mirrors {
        Mirror1
        Mirror2
        Mirror3
    }
    state Issuers {
        Issuer1
        Issuer2
        Issuer3
    }
    Issuer1 --> MirrorMirror
    Issuer2 --> MirrorMirror
    Issuer3 --> MirrorMirror
    Mirror1 --> MirrorMirror
    Mirror2 --> MirrorMirror
    Mirror3 --> MirrorMirror
    MirrorMirror --> Mirror3


    State MirrorMirror {
        Direction LR
        ld: Log Data
    }
```
