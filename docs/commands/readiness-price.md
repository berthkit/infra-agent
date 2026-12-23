# infra readiness price

Prints the costs of the target for a [readiness file](../formats/readiness.md): the rows of `cost.target` with their source and the date of reading. The prices come from the public price list of Scaleway. You paste the rows into the file yourself.

```text
infra readiness price FILE [--json]
```

`FILE` has the extension `.yaml` and at most 1 MiB. The command never changes it and writes no other file.

| Exit code | Meaning |
| --- | --- |
| 0 | the rows are printed, also when no cost is known |
| 1 | error: `FILE` cannot be read or has a finding, or the price list cannot be read (`PRICING-FETCH-001`, `PRICING-DATA-001`); no row is printed |

## Network

The whole file is checked first. Then the command reads the list from `api.scaleway.com` over HTTPS, without an account, a token or a proxy. The requests are the same for every file: they hold nothing of `FILE`, not even a region. No option chooses another list, and the list is not kept.

The prices are as trustworthy as TLS and your workstation. The rule of the account guard for the variables `OPENSSL_*` (`GUARD-ENV-006`) does not run here.

## Result

YAML in the form of the file; notes stand in it as comments. The amounts of this example are made up:

```yaml
# Without a cost:
# inv-002: no option is chosen
cost:
  target:
    status: "assessed"
    rows:
      - item: "inv-001"
        monthly:
          origin: "tool"
          claim: "assessment"
          sources:
            - "scaleway-price-list"
          status: "known"
          amount: "73.00"
          currency: "EUR"
          basis: "List price before tax, 730 hours a month: Standard Multi-AZ storage of 100 GB. Not included: traffic, other storage classes, announced price changes."
          period: "month"
          method: "list_price"
      - item: "inv-002"
        monthly:
          status: "unknown"
          reason: "pending_decision"
sources:
  "scaleway-price-list":
    title: "Scaleway public product catalog, list prices"
    ref: "https://api.scaleway.com/product-catalog/v2alpha1/public-catalog/products"
    read: 2026-12-22
    via: "api"
```

Replace `cost.target` of the file with the printed one, and add the entry to `sources`. The rows have `origin: "tool"`, so the file needs `mode: "mixed"` and the `toolVersion` of this `infra`; a comment says so when it has something else. Rows that you wrote by hand are not in the result: keep them where the command has no cost.

With `--json` the data has the same `cost` and `sources`, `notes` (why a resource has no cost, by its id) and `hints` (what to set in `meta`).

## What is priced

Only the `option` of the [mapping](../formats/readiness.md#mapping) counts, in its `targetRegion` or that of `meta`.

| `option` | Cost of a month | Needs | Not included |
| --- | --- | --- | --- |
| `object-storage` | Standard Multi-AZ storage of the whole row | `dataVolume` | traffic, other storage classes |
| `managed-postgres` | one node and a 5K disk, times `count`; `small`, `medium` and `large` are DB-POP2-2C-8G, DB-POP2-4C-16G and DB-POP2-8C-32G | `sizeClass`, `storageGb`, `highAvailability: false` | backups, traffic, public IP address |

- A month has 730 hours. The price is the list price of the day, before tax; changes that the provider has announced are not in it, so price an older report again.
- An amount is rounded up to a cent, and below one cent to 4 places.
- A cost is known only when every part of it is. `infra` never prints a part of a sum and never a cost of zero.

| `reason` | When |
| --- | --- |
| `no_equivalent` | the target has no such service |
| `pending_decision` | no `option` is chosen; or `highAvailability` is `true`, because the provider does not say whether the disk of the second node is billed too |
| `no_tool_support` | `infra` has no price for the option, or the amount has more than 12 digits |
| `no_source` | a quantity is missing or 0; the list has no price for the region, a price of zero, or a product in another form than `infra` knows |

**A quantity of 0 is `no_source` too.** It often means that nobody measured it. When the cost really is zero, write the amount by hand, with `origin: "manual"`.

The command prices no stage and changes nothing about the approval of its cost.

Codes: [PRICING](../codes.md#pricing-codes), [READINESS](../codes.md#readiness-codes), [INPUT](../codes.md#input-codes).
