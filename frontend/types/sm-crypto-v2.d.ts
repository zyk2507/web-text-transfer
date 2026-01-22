declare module "sm-crypto-v2" {
  export const sm2: {
    doEncrypt(data: string, publicKey: string, cipherMode: number): string;
  };
}
