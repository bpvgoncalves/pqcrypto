
#' @keywords internal
as_key <- function(object, ...) {
  UseMethod("as_key")
}

#' @keywords internal
as_key.pqcrypto_der_encrypted_private_key <- function(object, ...) {

  struct <- PKI::ASN1.decode(object)

  ciphertext <- c(struct[[2]])

  attr(ciphertext, "aes_iv") <- c(struct[[1]][[2]][[2]][[2]][[1]])
  attr(ciphertext, "aes_algo") <- as.character(PKI::as.oid(struct[[1]][[2]][[2]][[1]]))
  attr(ciphertext, "aes_icv_len") <- BIGNUM_to_int(struct[[1]][[2]][[2]][[2]][[2]])
  attr(ciphertext, "kdf_salt") <- c(struct[[1]][[2]][[1]][[2]][[1]])
  attr(ciphertext, "kdf_size") <- BIGNUM_to_int(struct[[1]][[2]][[1]][[2]][[3]])
  attr(ciphertext, "kdf_iter") <- BIGNUM_to_int(struct[[1]][[2]][[1]][[2]][[2]])
  attr(ciphertext, "kdf_algo") <- as.character(PKI::as.oid(struct[[1]][[2]][[1]][[2]][[4]][[1]]))
  attr(ciphertext, "class") <- "pqcrypto_encrypted_private_key"

  invisible(ciphertext)
}

#' @keywords internal
as_key.pqcrypto_der_private_key <- function(object, ...) {

  struct <- PKI::ASN1.decode(object)

  version <- as.integer(PKI::ASN1.decode(struct[[1]])[[1]])
  key_algoritm <- as.character(PKI::as.oid(struct[[2]][[1]]))
  key <- c(struct[[3]])
  id <- c(PKI::ASN1.decode(struct[[4]])[[1]][[3]])

  pk <- structure(key,
                  version = version,
                  algorithm = key_algoritm,
                  key_id = id,
                  class = "pqcrypto_private_key")

  invisible(pk)
}

#' @keywords internal
as_key.pqcrypto_der_public_key <- function(object, ...) {

  struct <- PKI::ASN1.decode(object)

  key_algoritm <- as.character(PKI::as.oid(struct[[1]][[1]]))
  key <- c(struct[[2]])

  pk <- structure(key,
                  algorithm = key_algoritm,
                  class = "pqcrypto_public_key")

  invisible(pk)
}
