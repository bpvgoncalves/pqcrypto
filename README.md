
<!-- README.md is generated from README.Rmd. Please edit that file -->

# pqcrypto

<!-- badges: start -->

[![Lifecycle:
superseded](man/figures/lifecycle-superseded.svg)](https://lifecycle.r-lib.org/articles/stages.html#superseded)
[![R-CMD-check](https://github.com/bpvgoncalves/pqcrypto/actions/workflows/R-CMD-check.yaml/badge.svg)](https://github.com/bpvgoncalves/pqcrypto/actions/workflows/R-CMD-check.yaml)
[![Codecov test
coverage](https://codecov.io/gh/bpvgoncalves/pqcrypto/branch/main/graph/badge.svg)](https://app.codecov.io/gh/bpvgoncalves/pqcrypto?branch=main)
<!-- badges: end -->

> **Superseded for production use.** For new work, use the actively
> maintained [`openssl`](https://cran.r-project.org/package=openssl) R
> package, which is the robust choice for current cryptographic
> functionality. This repository remains available as an experimental
> learning project, and development may continue on the `develop`
> branch. The [migration vignette](vignettes/migrating-to-openssl.Rmd)
> compares both packages side by side and can help migrate any existing
> `pqcrypto` use.

The `pqcrypto` package makes available to R users some of the latest
developments in post-quantum cryptography, covering:

- Secure key establishment (secret key encapsulation);
- Digital signatures

## Installation

You can install the development version of pqcrypto from
[GitHub](https://github.com/) with:

``` r
# install.packages("devtools")
devtools::install_github("bpvgoncalves/pqcrypto")
```

## Example

For examples on how to use the package please refer to the vignettes.
