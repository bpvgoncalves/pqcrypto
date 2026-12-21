# pqcrypto 0.4.1

##### Internals
 - (BREAKING) Change default pbkdf2 iterations to 100,000.

# pqcrypto 0.4.0

##### Fix
 - Avoid errors when unsigned attributes not present in the signature.

##### Internals
 - Synchronize code with pq-crystals repos.
 - Change identifiers to match official OIDs for some algorithms.
 - Change key encryption scheme.
 - Change timestamp server.
 - (BREAKING) Use proper key derivation form password.

# pqcrypto 0.3.0

##### New Features
 - Rename Kyber and Dilithium functions to match their FIPS' algorithm family names.  
 Old functions softly deprecated.

##### Internals
 - Synchronize code with pq-crystals repos.
 - Synchronize code with sphincs+ repos.

# pqcrypto 0.2.1

##### Fix
 - TSA secure time stamp defaults to use system time on http error or disconnection

##### Internals
 - Fix some problems preventing R CMD Check to work in some R/OS versions
 - Add additional tests to the suite

# pqcrypto 0.2.0

##### New Features
 - Specialized `print()` for some pqcrypto_* objects
 - Add `write_key()` and `open_key()` for key saving and retrieval
 - Digital Signatures:
   - Add new signing algorithm: Sphincs+
   - Add `write_signature()`and `read_signature()`for digital signatures saving and retrieval
   - Add signed metadata to digital signatures
   - Add secure time stamp from https://freetsa.org to digital signatures
 - Add envelope to send encrypted data and key
 - Add `write_envelope()`and `read_envelope()`for envelope saving and retrieval


##### Internals
 - Some changes to classes, new tests, lib compilation, ...
 - Change data types from integer to raw

# pqcrypto 0.1.0

 - Initial public version.
