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
                Console.WriteLine("0) Exit");
                Console.Write("Choose the operation: ");
                var key = Console.ReadLine();

                if (key == "0") break;
                if (key == "1")
                    RunSymmetric(FileAlgorithm.DES, false);
                else if (key == "2")
                    RunSymmetric(FileAlgorithm.DES, true);
                else if (key == "3")
                    RunSymmetric(FileAlgorithm.TripleDES, false);
                else if (key == "4")
                    RunSymmetric(FileAlgorithm.TripleDES, true);
                else if (key == "5")
                    RunSymmetric(FileAlgorithm.AES, false);
                else if (key == "6")
                    RunSymmetric(FileAlgorithm.AES, true);
                else
                    Console.WriteLine("Try again.");

                Console.WriteLine();
            }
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
