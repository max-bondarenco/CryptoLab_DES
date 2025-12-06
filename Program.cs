using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace DES
{
    class Program
    {
        enum FileAlgorithm { DES, TripleDES, AES }

        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;

            while (true)
            {
                Console.WriteLine("1) Encrypt (DES)");
                Console.WriteLine("2) Decrypt (DES)");
                Console.WriteLine("3) Encrypt (TripleDES)");
                Console.WriteLine("4) Decrypt (TripleDES)");
                Console.WriteLine("5) Encrypt (AES)");
                Console.WriteLine("6) Decrypt (AES)");
                Console.WriteLine("7) Generate RSA keys");
                Console.WriteLine("8) Encrypt (RSA)");
                Console.WriteLine("9) Decrypt (RSA)");
                Console.WriteLine("0) Exit");
                Console.Write("Choose the operation: ");
                var key = Console.ReadLine();
                if (key == "0") break;

                switch (key)
                {
                    case "1": RunSymmetric(FileAlgorithm.DES, false); break;
                    case "2": RunSymmetric(FileAlgorithm.DES, true); break;
                    case "3": RunSymmetric(FileAlgorithm.TripleDES, false); break;
                    case "4": RunSymmetric(FileAlgorithm.TripleDES, true); break;
                    case "5": RunSymmetric(FileAlgorithm.AES, false); break;
                    case "6": RunSymmetric(FileAlgorithm.AES, true); break;
                    case "7": GenerateRSAKeys(); break;
                    case "8": RSAEncrypt(); break;
                    case "9": RSADecrypt(); break;
                    default: Console.WriteLine("Try again."); break;
                }

                Console.WriteLine();
            }
        }

        static void GenerateRSAKeys()
        {
            using var rsa = new RSACryptoServiceProvider(2048);
            rsa.PersistKeyInCsp = false;

            string publicKey = rsa.ToXmlString(false);  // public only
            string privateKey = rsa.ToXmlString(true);  // public + private

            File.WriteAllText("public.key", publicKey);
            File.WriteAllText("private.key", privateKey);

            Console.WriteLine("RSA key pair generated!");
            Console.WriteLine("Public key saved to public.key");
            Console.WriteLine("Private key saved to private.key");
        }

        static void RSAEncrypt()
        {
            if (!File.Exists("public.key"))
            {
                Console.WriteLine("Public key not found. Generate keys first.");
                return;
            }

            string text = File.ReadAllText("plain.txt");
            byte[] data = Encoding.UTF8.GetBytes(text);

            using var rsa = new RSACryptoServiceProvider();
            rsa.PersistKeyInCsp = false;
            rsa.FromXmlString(File.ReadAllText("public.key"));

            byte[] encrypted = rsa.Encrypt(data, false);
            File.WriteAllBytes("plain.enc", encrypted);
            Console.WriteLine("File encrypted using RSA: plain.enc");
        }

        static void RSADecrypt()
        {
            if (!File.Exists("private.key"))
            {
                Console.WriteLine("Private key not found. Generate keys first.");
                return;
            }

            byte[] encrypted = File.ReadAllBytes("plain.enc");

            using var rsa = new RSACryptoServiceProvider();
            rsa.PersistKeyInCsp = false;
            rsa.FromXmlString(File.ReadAllText("private.key"));

            byte[] decrypted = rsa.Decrypt(encrypted, false);
            File.WriteAllText("plain.dec.txt", Encoding.UTF8.GetString(decrypted));
            Console.WriteLine("File decrypted using RSA: plain.dec.txt");
        }

        static void RunSymmetric(FileAlgorithm alg, bool decryptMode)
        {
            string basePath = "./plain.txt";

            if (!decryptMode && !File.Exists(basePath))
                File.WriteAllText(basePath, "Hello world! This was automatically generated.");

            Console.WriteLine("Select the cipher mode:");
            Console.WriteLine("1) CBC");
            Console.WriteLine("2) ECB");
            Console.Write("Leave empty for default (CBC): ");

            var mchoice = Console.ReadLine();
            CipherMode mode = mchoice switch
            {
                "2" => CipherMode.ECB,
                _ => CipherMode.CBC,
            };

            bool autoGen = false;
            if (!decryptMode)
            {
                Console.Write("Generate key automatically? (y/n): ");
                autoGen = Console.ReadLine().Trim().ToLower() == "y";
            }

            byte[] keyBytes, ivBytes;
            using (SymmetricAlgorithm provider = CreateProvider(alg))
            {
                provider.Mode = mode;

                if (!decryptMode && autoGen)
                {
                    provider.GenerateKey();
                    provider.GenerateIV();
                    keyBytes = provider.Key;
                    ivBytes = provider.IV;

                    Console.WriteLine($"Generated key (hex): {ByteArrayToHex(keyBytes)}");
                    Console.WriteLine($"Generated iv  (hex): {ByteArrayToHex(ivBytes)}");
                }
                else
                {
                    Console.Write($"Insert your key (hex): ");
                    string keyHex = Console.ReadLine().Trim();
                    if (string.IsNullOrEmpty(keyHex))
                    {
                        Console.WriteLine("Key required. Aborting.");
                        return;
                    }

                    try
                    {
                        keyBytes = HexToByteArray(keyHex);
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine("Invalid key hex: " + ex.Message);
                        return;
                    }

                    if (mode == CipherMode.ECB)
                    {
                        ivBytes = new byte[provider.BlockSize / 8];
                    }
                    else
                    {
                        Console.Write($"Insert IV (hex) (must match block size {provider.BlockSize/8} bytes): ");
                        string ivHex = Console.ReadLine().Trim();
                        if (string.IsNullOrEmpty(ivHex))
                        {
                            Console.WriteLine("IV required for this mode. Aborting.");
                            return;
                        }

                        try
                        {
                            ivBytes = HexToByteArray(ivHex);
                        }
                        catch (Exception ex)
                        {
                            Console.WriteLine("Invalid IV hex: " + ex.Message);
                            return;
                        }
                    }

                    try
                    {
                        provider.Key = keyBytes;
                        provider.IV = ivBytes;
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine("Key/IV size mismatch: " + ex.Message);
                        return;
                    }
                }
            }

            string encPath = Path.ChangeExtension(basePath, ".enc");
            string decPath = Path.ChangeExtension(basePath, ".dec.txt");
            string keyFilePath = Path.ChangeExtension(encPath, ".key");

            if (!decryptMode)
            {
                try
                {
                    EncryptFile(basePath, encPath, alg, keyBytes, ivBytes, mode);
                    Console.WriteLine($"Encrypted file: {encPath}");

                    File.WriteAllText(keyFilePath,
                        $"Algorithm:{alg}\nMode:{mode}\nKeyHex:{ByteArrayToHex(keyBytes)}\nIVHex:{ByteArrayToHex(ivBytes)}");
                    Console.WriteLine($"Saved key/iv into: {keyFilePath} (store this safely)");
                }
                catch (Exception ex)
                {
                    Console.WriteLine("Caught error during encryption: " + ex.Message);
                }
            }
            else
            {
                if (!File.Exists(encPath))
                {
                    Console.WriteLine($"Encrypted file not found: {encPath}");
                    Console.WriteLine("If you have a different filename, place it as './plain.enc' or change code.");
                    return;
                }

                try
                {
                    DecryptFile(encPath, decPath, alg, keyBytes, ivBytes, mode);
                    Console.WriteLine($"Decrypted file: {decPath}");
                }
                catch (CryptographicException cex)
                {
                    Console.WriteLine("Cryptographic error during decryption: " + cex.Message);
                    Console.WriteLine("Possible causes: wrong key/IV, wrong mode (CBC vs ECB), wrong padding or corrupted cipher.");
                }
                catch (Exception ex)
                {
                    Console.WriteLine("Caught error during decryption: " + ex.Message);
                }
            }
        }

        static void EncryptFile(string inputPath, string outputPath, FileAlgorithm alg, byte[] key, byte[] iv, CipherMode mode)
        {
            using SymmetricAlgorithm provider = CreateProvider(alg);
            provider.Key = key;
            provider.IV = iv;
            provider.Mode = mode;
            provider.Padding = PaddingMode.PKCS7;

            using FileStream fsOut = new FileStream(outputPath, FileMode.Create, FileAccess.Write);
            using ICryptoTransform encryptor = provider.CreateEncryptor();
            using CryptoStream cs = new CryptoStream(fsOut, encryptor, CryptoStreamMode.Write);
            using FileStream fsIn = new FileStream(inputPath, FileMode.Open, FileAccess.Read);

            fsIn.CopyTo(cs);
            cs.FlushFinalBlock();
        }

        static void DecryptFile(string inputPath, string outputPath, FileAlgorithm alg, byte[] key, byte[] iv, CipherMode mode)
        {
            using SymmetricAlgorithm provider = CreateProvider(alg);
            provider.Key = key;
            provider.IV = iv;
            provider.Mode = mode;
            provider.Padding = PaddingMode.PKCS7;

            using FileStream fsIn = new FileStream(inputPath, FileMode.Open, FileAccess.Read);
            using ICryptoTransform decryptor = provider.CreateDecryptor();
            using CryptoStream cs = new CryptoStream(fsIn, decryptor, CryptoStreamMode.Read);
            using FileStream fsOut = new FileStream(outputPath, FileMode.Create, FileAccess.Write);

            cs.CopyTo(fsOut);
        }

        static SymmetricAlgorithm CreateProvider(FileAlgorithm alg)
        {
            return alg switch
            {
                FileAlgorithm.DES => (SymmetricAlgorithm)new DESCryptoServiceProvider(),
                FileAlgorithm.TripleDES => (SymmetricAlgorithm)new TripleDESCryptoServiceProvider(),
                FileAlgorithm.AES => (SymmetricAlgorithm)new AesCryptoServiceProvider(),
                _ => throw new ArgumentException("Undefined algorithm"),
            };
        }

        static string ByteArrayToHex(byte[] bytes)
        {
            StringBuilder sb = new StringBuilder(bytes.Length * 2);
            foreach (var b in bytes) sb.AppendFormat("{0:X2}", b);
            return sb.ToString();
        }

        static byte[] HexToByteArray(string hex)
        {
            hex = hex.Replace(" ", "");
            if (hex.Length % 2 != 0) throw new ArgumentException("Hex string must have even length");
            byte[] result = new byte[hex.Length / 2];
            for (int i = 0; i < result.Length; i++)
                result[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            return result;
        }
    }
}
