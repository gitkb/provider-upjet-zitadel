# Provider Upjet Zitadel

`provider-upjet-zitadel` is a [Crossplane](https://crossplane.io/) provider that
is built using [Upjet](https://github.com/crossplane/upjet) code
generation tools and exposes XRM-conformant managed resources for the
[Zitadel](https://zitadel.com/) API.

## Getting Started

Install the provider by using the following command after changing the image tag
to the [latest release](https://marketplace.upbound.io/providers/crossplane-contrib/provider-upjet-zitadel):
```
up ctp provider install crossplane-contrib/provider-upjet-zitadel:v0.1.0
```

Alternatively, you can use declarative installation:
```
cat <<EOF | kubectl apply -f -
---
apiVersion: pkg.crossplane.io/v1
kind: Provider
metadata:
  name: provider-upjet-zitadel
spec:
  package: xpkg.upbound.io/crossplane-contrib/provider-upjet-zitadel:v0.1.0
EOF
```

You can see the API reference [here](https://doc.crds.dev/github.com/crossplane-contrib/provider-upjet-zitadel).

## Developing

Run code-generation pipeline:
```console
go run cmd/generator/main.go "$PWD"
```

Run against a Kubernetes cluster:

```console
make run
```

Build, push, and install:

```console
make all
```

Build binary:

```console
make build
```

## Report a Bug

For filing bugs, suggesting improvements, or requesting new features, please
open an [issue](https://github.com/crossplane-contrib/provider-upjet-zitadel/issues).

## Instance observation

For Helm-bootstrapped installations, a provider-native read-only `Instance` can
discover the existing instance ID. `CustomDomain` and `TrustedDomain` can then
use native `instanceIdRef`/`instanceIdSelector` dependencies without a discovery
Job or injected IDs. See [the example and lifecycle guidance](examples/instance/README.md).

## Maintainer E2E checks

Ordinary pull-request CI runs without E2E credentials, including for forks.
**Privileged comment-based E2E is intentionally unavailable in this public
repository. A trusted private executor is required before enabling it.**
The policy checks live repository identity and requires private visibility;
public, internal, or unknown visibility is rejected before status writes or
cloud execution. Public PR workflows can choose repository concurrency groups,
so comment authorization and a public-repository queue cannot isolate shared
cloud resources. The private executor must exclude untrusted workflow scheduling.
Provisioning that executor is separate follow-up work.

The following admission contract applies to a trusted private executor containing
reviewed changes. Only open PRs whose head and base belong to that executor's
repository may run, requested by someone with repository write or admin access.
Choose examples whose required provider configuration and external services
are prepared by the E2E setup. After reviewing the exact head commit, replace
both placeholders in this command template:

```text
/test-examples="examples/<prepared-example>.yaml" sha=<40-character-head-commit-sha>
```

The current setup creates only the legacy `ProviderConfig/default`. For
`examples/instance/observation.yaml`, prepare `ClusterProviderConfig/default`
and namespaced `ProviderConfig/system-domains` with the credentials described
in [the instance example](examples/instance/README.md) before selecting it.

Use comma-separated paths under `examples/` or `examples-generated/` to select
YAML files or directories. Explicit selector order is preserved; files within
each directory are sorted and duplicates run once. The SHA must match the
current PR head; a later push requires a new review and command. Fork PRs are
rejected even when a maintainer posts the command.

Admission and status jobs load policy from the workflow's trusted commit.
Only the test job checks out the approved PR commit, with a read-only token and
without persisted Git credentials. Status reporting runs in separate jobs.

In a trusted private executor, approved E2E jobs are serialized per repository.
Up to 100 approved jobs may wait; excess requests are rejected. Unapproved
requests never enter this execution queue. The overall test-job deadline keeps
the prior six-hour limit; cleanup remains best effort.

Status writers serialize per approved commit and example selection. A stable
status context lets a fresh passing approval clear an earlier failure, and the
workflow's increasing run number prevents a late older report from overwriting
a newer approval. Result-only retries close the same pending check. Pending
statuses remain accurate while jobs wait, and skipped or cancelled execution
reports an error; the reporting job logs the execution and pending-writer results.
