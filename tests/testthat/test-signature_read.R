test_that("Signature Writing works: ML-DSA", {
  local_granted_timestamp()

  key <- keygen_ml_dsa(2)
  important_message <- "Hello world!!"
  signature <- sign_ml_dsa(key$private, important_message)
  fn <- write_signature(signature)

  retrieved_signature <- read_signature(fn)
  expect_identical(signature, retrieved_signature)

  expect_error(read_signature("/not_a_valid/file"),
               "Invalid 'file_name'")
})

test_that("Signature Writing works: SLH-DSA", {
  local_granted_timestamp()

  key <- keygen_slh_dsa()
  important_message <- "Hello world!!"
  signature <- sign_slh_dsa(key$private, important_message)
  fn <- write_signature(signature)

  retrieved_signature <- read_signature(fn)
  expect_identical(signature, retrieved_signature)

  expect_error(read_signature("/not_a_valid/file"),
               "Invalid 'file_name'")
})

test_that("ML-DSA and SLH-DSA signature files round-trip after timestamp fallback", {
  message <- "Signed without a timestamp token"
  path <- withr::local_tempfile()

  algorithms <- list(
    list(keygen = keygen_ml_dsa, sign = sign_ml_dsa, verify = verify_ml_dsa),
    list(keygen = keygen_slh_dsa, sign = sign_slh_dsa, verify = verify_slh_dsa)
  )

  for (algorithm in algorithms) {
    key <- algorithm$keygen()
    signature <- httptest2::without_internet(algorithm$sign(key$private, message))
    expect_false("unsigned_attrs" %in% names(signature$signer_infos))

    write_signature(signature, path)
    retrieved <- read_signature(path)
    expect_identical(retrieved, signature)
    expect_true(algorithm$verify(message, retrieved, key$public))
  }
})

test_that("read_signature accepts signer info with the optional field omitted", {
  key <- keygen_ml_dsa()
  signature <- httptest2::without_internet(
    sign_ml_dsa(key$private, "Signed without unsigned attributes")
  )
  path <- withr::local_tempfile()

  write_signature(signature, path)
  signed_data <- PKI::ASN1.decode(readBin(path, raw(), file.info(path)$size))
  signer_info <- PKI::ASN1.decode(signed_data[[4L]])
  expect_length(signer_info, 7L)
  expect_identical(PKI::ASN1.encode(signer_info[[7L]]), as.raw(c(5L, 0L)))

  # Remove the NULL tag and re-encode both enclosing DER lengths.
  signer_info[[7L]] <- NULL
  signed_data[[4L]] <- PKI::ASN1.item(PKI::ASN1.encode(signer_info), 49L)
  writeBin(PKI::ASN1.encode(signed_data), path)

  der <- readBin(path, raw(), file.info(path)$size)
  expect_length(PKI::ASN1.decode(PKI::ASN1.decode(der)[[4L]]), 6L)
  expect_identical(read_signature(path), signature)
})
