test_that("BIGNUM conversion handles short and full-width values", {
  expect_identical(BIGNUM_to_int(as.raw(c(0x01, 0x02))), 258)
  expect_identical(BIGNUM_to_int(as.raw(c(0x01, 0x02, 0x03, 0x04))), 16909060)
})

test_that("BIGNUM conversion rejects invalid inputs", {
  expect_error(BIGNUM_to_int(1L), "A raw vector is expected", fixed = TRUE)
  expect_error(BIGNUM_to_int(raw(5L)), "BIGNUM too big", fixed = TRUE)
})
