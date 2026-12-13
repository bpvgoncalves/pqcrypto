test_that("DER booleans use canonical octets", {
  expect_identical(as.der(TRUE), as.raw(c(1L, 1L, 255L)))
  expect_identical(as.der(FALSE), as.raw(c(1L, 1L, 0L)))
})

test_that("DER timestamps switch encoding at the 1950 and 2050 boundaries", {
  cases <- list(
    list("1949-12-31 23:59:59", 24L, "19491231235959Z"),
    list("1950-01-01 00:00:00", 23L, "500101000000Z"),
    list("2049-12-31 23:59:59", 23L, "491231235959Z"),
    list("2050-01-01 00:00:00", 24L, "20500101000000Z")
  )

  for (case in cases) {
    time <- as.POSIXct(case[[1]], tz = "UTC")
    timestamp <- structure(
      format(time, "%Y-%m-%dT%H:%M:%SZ", tz = "UTC"),
      unix_ts = as.numeric(time),
      class = "pqcrypto_timestamp"
    )

    value <- charToRaw(case[[3]])
    expect_identical(as.der(timestamp), c(as.raw(c(case[[2]], length(value))), value))
  }
})
