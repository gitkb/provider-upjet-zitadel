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
The privileged E2E workflow accepts only open PRs whose head and base belong
to this repository, requested by someone with repository write or admin access.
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
current PR head; a later push
requires a new review and command. Fork PRs are rejected even if a maintainer
posts the command. To test a contribution with privileged E2E credentials, first
review it and move the approved changes to a branch in this repository.

The admission and status jobs load policy from the workflow's trusted commit.
Only the test job checks out the approved PR commit, with a read-only token and
without persisted Git credentials. Status reporting runs in separate jobs.

Approved E2E executions are serialized per repository so runs using shared cloud
credentials and resource names cannot overlap. A new request does not cancel a
running test or its cleanup. Up to 100 approved executions may wait; excess
requests are rejected. Unapproved requests never enter this execution queue.
Each workflow run reports under its own commit-status context, isolating
independent approvals. Reruns update that same logical check so retrying a failed
reporting job closes the original pending status.
