
msg_to_raw <- function(msg) {
  serialize(msg, NULL)
}


#' Custom stop and message functions
#'
#' Make use of cli package, when available, for prettier console output, or use
#' R base functions otherwise.
#'
#' @param m    message to be printed
#'
#' @noRd
pq_stop <- function(m, call = parent.frame()) {
  cli::cli_abort(m, call = call)
}

pq_msg <- function(m) {
  cli::cli_bullets(m)
  invisible(m)
}

key_from_pass <- function(x,
                          s = openssl::rand_bytes(16L),
                          len = 32L,
                          iter = 100000L,
                          algo = "HMAC_SHA512" ) {

  rkdf::rkdf_kdf_pbkdf2(x, s, len, iter, algo)
}

get_timestamp <- function() {

  now <- Sys.time()
  ts <- strftime(now, "%Y-%m-%dT%H:%M:%SZ", tz="UTC")
  attr(ts, "unix_ts") <- as.integer(now)
  class(ts) <- "pqcrypto_timestamp"

  invisible(ts)
}

object_mapper <- function(x) {

  # Own OID obtained from https://freeoid.pythonanywhere.com for pqcrypto package
  # Root OID:  1.3.6.1.4.1.54392.5.1859
  #            1.3.6.1.4.1.54392.5.1859.0       - Reserved
  #            1.3.6.1.4.1.54392.5.1859.1       - Algorithms
  #            1.3.6.1.4.1.54392.5.1859.1.1     - Algorithms - ML-KEM Family
  #            1.3.6.1.4.1.54392.5.1859.1.1.x   - Algorithms - ML-KEM Family - Algorithm X
  #            1.3.6.1.4.1.54392.5.1859.1.2     - Algorithms - ML-DSA Family
  #            1.3.6.1.4.1.54392.5.1859.1.2.x   - Algorithms - ML-DSA Family - Algorithm X
  #            1.3.6.1.4.1.54392.5.1859.1.3     - Algorithms - SLH-DSA/Sphincs+ Family
  #            1.3.6.1.4.1.54392.5.1859.1.3.x   - Algorithms - SLH-DSA/Sphincs+ Family - Algorithm X
  # The above OIDs were replaced by official ones once these were registered.

  # NIST Registered OIDs
  # https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
  #
  #           nistAlgorithms OBJECT IDENTIFIER ::= { joint-iso-ccitt(2) country(16) us(840)
  #                                                 organization(1) gov(101) csor(3)
  #                                                 nistAlgorithm(4) }
  #
  #           kems OBJECT IDENTIFIER ::= { nistAlgorithms 4 }
  #
  #           id-alg-ml-kem-512 OBJECT IDENTIFIER ::= { kems 1 }
  #           id-alg-ml-kem-768 OBJECT IDENTIFIER ::= { kems 2 }
  #           id-alg-ml-kem-1024 OBJECT IDENTIFIER ::= { kems 3 }
  mapper <- c("2.16.840.1.101.3.4.4.1"     = c("ML-KEM-512"),
              "2.16.840.1.101.3.4.4.2"     = c("ML-KEM-768"),
              "2.16.840.1.101.3.4.4.3"     = c("ML-KEM-1024"),

  #           sigAlgs OBJECT IDENTIFIER ::= { nistAlgorithms 3 }
  #
  #           id-ml-dsa-44 OBJECT IDENTIFIER ::= { sigAlgs 17 }
  #           id-ml-dsa-65 OBJECT IDENTIFIER ::= { sigAlgs 18 }
  #           id-ml-dsa-87 OBJECT IDENTIFIER ::= { sigAlgs 19 }
              "2.16.840.1.101.3.4.3.17"    = c("ML-DSA-44"),
              "2.16.840.1.101.3.4.3.18"    = c("ML-DSA-65"),
              "2.16.840.1.101.3.4.3.19"    = c("ML-DSA-87"),

  #           id-slh-dsa-sha2-128s OBJECT IDENTIFIER ::= { sigAlgs 20 }
  #           id-slh-dsa-sha2-128f OBJECT IDENTIFIER ::= { sigAlgs 21 }
  #           id-slh-dsa-sha2-192s OBJECT IDENTIFIER ::= { sigAlgs 22 }
  #           id-slh-dsa-sha2-192f OBJECT IDENTIFIER ::= { sigAlgs 23 }
  #           id-slh-dsa-sha2-256s OBJECT IDENTIFIER ::= { sigAlgs 24 }
  #           id-slh-dsa-sha2-256f OBJECT IDENTIFIER ::= { sigAlgs 25 }
  #           id-slh-dsa-shake-128s OBJECT IDENTIFIER ::= { sigAlgs 26 }
  #           id-slh-dsa-shake-128f OBJECT IDENTIFIER ::= { sigAlgs 27 }
  #           id-slh-dsa-shake-192s OBJECT IDENTIFIER ::= { sigAlgs 28 }
  #           id-slh-dsa-shake-192f OBJECT IDENTIFIER ::= { sigAlgs 29 }
  #           id-slh-dsa-shake-256s OBJECT IDENTIFIER ::= { sigAlgs 30 }
  #           id-slh-dsa-shake-256f OBJECT IDENTIFIER ::= { sigAlgs 31 }
              "2.16.840.1.101.3.4.3.20"    = c("SLH-DSA-SHA2-128S"),
              "2.16.840.1.101.3.4.3.21"    = c("SLH-DSA-SHA2-128F"),
              "2.16.840.1.101.3.4.3.22"    = c("SLH-DSA-SHA2-192S"),
              "2.16.840.1.101.3.4.3.23"    = c("SLH-DSA-SHA2-192F"),
              "2.16.840.1.101.3.4.3.24"    = c("SLH-DSA-SHA2-256S"),
              "2.16.840.1.101.3.4.3.25"    = c("SLH-DSA-SHA2-256F"),
              "2.16.840.1.101.3.4.3.26"    = c("SLH-DSA-SHAKE-128S"),
              "2.16.840.1.101.3.4.3.27"    = c("SLH-DSA-SHAKE-128F"),
              "2.16.840.1.101.3.4.3.28"    = c("SLH-DSA-SHAKE-192S"),
              "2.16.840.1.101.3.4.3.29"    = c("SLH-DSA-SHAKE-192F"),
              "2.16.840.1.101.3.4.3.30"    = c("SLH-DSA-SHAKE-256S"),
              "2.16.840.1.101.3.4.3.31"    = c("SLH-DSA-SHAKE-256F")
  )
  mapper[x]
}

as.cms_data <- function(data) {

  raw_data <- serialize(data, NULL)
  attr(raw_data, "content_type") <- "1.2.840.113549.1.7.1"
  class(raw_data) <- "pqcrypto_cms_id_data"

  invisible(raw_data)
}

as.cms_signature_info <- function(private_key, signed_attrs, dig_signature, unsigned_attrs = NULL) {

  s_info <- list(version = 3L,
                 sid = attr(private_key, "key_id"),
                 digest_algorithm = "2.16.840.1.101.3.4.2.10",
                 signed_attrs = signed_attrs,
                 signature_algorithm = attr(private_key, "algorithm"),
                 signature = dig_signature)
  if (!is.null(unsigned_attrs)) {
    s_info$unsigned_attrs <- unsigned_attrs
    class(s_info$unsigned_attrs) <- "pqcrypto_cms_unsigned_attrs"
  }
  class(s_info) <- "pqcrypto_cms_signature_info"

  invisible(s_info)
}

as.cms_signed_data <- function(content, s_info) {

  signed_data <- list(version = 3L,
                      digest_algorithms = s_info$digest_algorithm,
                      encap_content_info = content,
                      signer_infos = s_info)
  attr(signed_data, "content_type") <- "1.2.840.113549.1.7.2"
  class(signed_data) <- "pqcrypto_cms_id_signed_data"

  invisible(signed_data)
}

as.cms_encrypted_content <- function(content, encrypt_key) {

  content_enc <- openssl::aes_cbc_encrypt(content, encrypt_key)

  enc_content <- list(content_type = attr(content, "content_type"),
                      content_encryption_algorithm = list(oid = "2.16.840.1.101.3.4.1.42",
                                                          param_iv = attr(content_enc, "iv")),
                      encrypted_content = c(content_enc))
  class(enc_content) <- "pqcrypto_cms_encrypted_content"

  invisible(enc_content)
}

as.cms_key_transport_recipient <- function(public_key, encap_key) {

  key_transport <- list(version = 2L,
                        rid = unclass(openssl::sha3(public_key, 224)),
                        encryption_algo = attr(public_key, "algorithm"),
                        encrypted_key = encap_key)
  class(key_transport) <- "pqcrypto_cms_key_transport_recipient"

  invisible(key_transport)
}

as.cms_enveloped_data <- function(message, public_key) {

  data <- as.cms_data(message)

  encap_key <- encapsulate_ml_kem(public_key)

  encrypted_content <- as.cms_encrypted_content(data, encap_key$shared_secret)
  r_info<- as.cms_key_transport_recipient(public_key, encap_key$encapsulation)

  env <- list(version = 2L,
              recipient_infos = r_info,
              encrypted_content_info = encrypted_content)
  attr(env, "content_type") <- "1.2.840.113549.1.7.3"
  class(env) <- "pqcrypto_cms_id_enveloped_data"

  invisible(env)
}

as.tsp_tsq <- function(data) {

  tsr <- list(version = 1L,
              message_imprint = list(algo = "2.16.840.1.101.3.4.2.3",
                                     hash = openssl::sha2(data, 512)))
  class(tsr) <- "pqcrypto_tsp_tsq"

  invisible(tsr)
}

BIGNUM_to_int <- function(x) {

  if (!is.raw(x)) pq_stop("A raw vector is expected.")
  if (length(x) > 4) pq_stop("BIGNUM too big to fit into an R integer.")

  x <- as.integer(x)
  if (length(x) < 4) x <- c(rep(0, 4 - length(x)), x)
  as.integer(sum(x * c(256^3, 256^2, 256, 1)))
}
