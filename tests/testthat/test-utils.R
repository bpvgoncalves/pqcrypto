test_that("BIGNUM conversion handles short and full-width values", {
  expect_identical(BIGNUM_to_int(as.raw(c(0x01, 0x02))), 258L)
  expect_identical(BIGNUM_to_int(as.raw(c(0x01, 0x02, 0x03, 0x04))), 16909060L)
})

test_that("BIGNUM conversion rejects invalid inputs", {
  expect_error(BIGNUM_to_int(1L), "A raw vector is expected", fixed = TRUE)
  expect_error(BIGNUM_to_int(raw(5L)), "BIGNUM too big", fixed = TRUE)
})

test_that("Default PBKDF2 iteration count round-trips through PKI DER INTEGER", {

  k <- key_from_pass("pass")
  encoded <- PKI::ASN1.encode(PKI::ASN1.item(PKI::as.BIGNUMint(k$parameters$iter), 2L))
  decoded <- BIGNUM_to_int(PKI::ASN1.decode(encoded))

  expect_identical(k$parameters$iter, decoded)
})
