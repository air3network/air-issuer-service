export interface InitializeUserRequestBody {
  partnerJwt: string;
}

export interface InitializeUserResponseBody {
  userId: string | null;
  did: string | null;
  publicKey: string | null;
  status: string | null;
  signingKey: { jwk: JsonWebKey } | null;
  /** Holder ML-KEM-768 public key (0x hex of the raw 1184 bytes); null or absent until provisioned. */
  kemPublicKey?: string | null;
}
