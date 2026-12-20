
test_that("secure time stamp testing", {

  content <- as.cms_data("message")
  tsq <- as.tsp_tsq(c(content))

  # No internet connection (use system time)
  httptest2::without_internet({

    expect_message({ts = get_timestamp_secure(tsq)},
                   "Invalid or no response")

    expect_true(inherits(ts, "list"))
    expect_length(ts, 2)
    expect_true(inherits(ts[[1]], "pqcrypto_timestamp"))
    expect_null(ts[[2]])
  })

  # Test output when httr2 package is not available.
  rN <- function(...) FALSE
  with_mocked_bindings({
    expect_message({ts = get_timestamp_secure(tsq)},
                   "Package 'httr2' is not available")

    expect_true(inherits(ts, "list"))
    expect_length(ts, 2)
    expect_true(inherits(ts[[1]], "pqcrypto_timestamp"))
    expect_null(ts[[2]])
    },
    requireNamespace = rN
  )

})

test_that("a TSA rejection falls back to system time", {
  # DER TimeStampResp containing PKIStatusInfo with status rejection (2).
  body <- as.raw(c(0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x02))
  httr2::local_mocked_responses(function(req) {
    httr2::response(status_code = 200L, body = body)
  })

  tsq <- as.tsp_tsq(c(as.cms_data("message")))
  expect_message(result <- get_timestamp_secure(tsq), "Time stamp not granted")
  expect_s3_class(result$ts, "pqcrypto_timestamp")
  expect_null(result$tsr)
})

test_that("a granted TSA response preserves the timestamp and response bytes", {
  body <- local_granted_timestamp()
  tsq <- as.tsp_tsq(c(as.cms_data("Hello world!!")))

  result <- get_timestamp_secure(tsq)

  expect_identical(c(result$ts), "2026-12-13T20:38:21Z")
  expect_identical(attr(result$ts, "unix_ts"), 1797194301L)
  expect_s3_class(result$ts, "pqcrypto_timestamp")
  expect_identical(result$tsr, structure(body, class = "pqcrypto_tsp_tsr"))
})
