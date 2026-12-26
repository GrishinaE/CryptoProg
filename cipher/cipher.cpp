#include <iostream>
#include <fstream>
#include <string>
#include <stdexcept>

#include <cryptopp/cryptlib.h>
#include <cryptopp/twofish.h>
#include <cryptopp/modes.h>
#include <cryptopp/filters.h>
#include <cryptopp/files.h>
#include <cryptopp/sha.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/osrng.h>
#include <cryptopp/secblock.h>

constexpr size_t SALT_SIZE = 16;
constexpr unsigned int PBKDF2_ITERATIONS = 10000;

void print_help(const char* prog_name) {
    std::cout << "Программа шифрования/расшифрования файлов (Twofish-256, режим CBC)\n"
              << "Использование:\n"
              << "  " << prog_name << " -m <enc|dec> -i <входной_файл> -o <выходной_файл> -p <пароль>\n\n"
              << "Параметры:\n"
              << "  -m, --mode <enc|dec>     Режим работы: enc (зашифрование) или dec (расшифрование)\n"
              << "  -i, --input <путь>       Путь к исходному файлу\n"
              << "  -o, --output <путь>      Путь к файлу для записи результата\n"
              << "  -p, --password <строка>  Пароль для выработки ключа шифрования\n"
              << "  -h, --help               Вывод данной справки\n\n"
              << "Примеры запуска:\n"
              << "  " << prog_name << " -m enc -i plain.txt -o encrypted.bin -p MySecretPass\n"
              << "  " << prog_name << " -m dec -i encrypted.bin -o decrypted.txt -p MySecretPass\n";
}

void derive_key_from_password(
    const std::string& password,
    const CryptoPP::SecByteBlock& salt,
    CryptoPP::SecByteBlock& key
) {
    CryptoPP::PKCS5_PBKDF2_HMAC<CryptoPP::SHA256> pbkdf;
    pbkdf.DeriveKey(
        key.BytePtr(),
        key.size(),
        0,
        reinterpret_cast<const CryptoPP::byte*>(password.data()),
        password.size(),
        salt.BytePtr(),
        salt.size(),
        PBKDF2_ITERATIONS
    );
}

void encrypt_file(
    const std::string& input_path,
    const std::string& output_path,
    const std::string& password
) {
    std::ifstream in(input_path, std::ios::binary);
    if (!in.is_open()) {
        throw std::runtime_error("Не удалось открыть исходный файл: " + input_path);
    }

    std::ofstream out(output_path, std::ios::binary);
    if (!out.is_open()) {
        throw std::runtime_error("Не удалось создать выходной файл: " + output_path);
    }

    CryptoPP::AutoSeededRandomPool prng;
    CryptoPP::SecByteBlock salt(SALT_SIZE);
    CryptoPP::SecByteBlock iv(CryptoPP::Twofish::BLOCKSIZE);
    CryptoPP::SecByteBlock key(CryptoPP::Twofish::MAX_KEYLENGTH); // 32 байта (256 бит)

    prng.GenerateBlock(salt.BytePtr(), salt.size());
    prng.GenerateBlock(iv.BytePtr(), iv.size());

    derive_key_from_password(password, salt, key);

    // Сохраняем соль и вектор инициализации в заголовок зашифрованного файла
    out.write(reinterpret_cast<const char*>(salt.BytePtr()), static_cast<std::streamsize>(salt.size()));
    out.write(reinterpret_cast<const char*>(iv.BytePtr()), static_cast<std::streamsize>(iv.size()));

    CryptoPP::CBC_Mode<CryptoPP::Twofish>::Encryption encryptor;
    encryptor.SetKeyWithIV(key.BytePtr(), key.size(), iv.BytePtr(), iv.size());

    CryptoPP::FileSource(
        in,
        true,
        new CryptoPP::StreamTransformationFilter(
            encryptor,
            new CryptoPP::FileSink(out)
        )
    );

    std::cout << "Файл успешно зашифрован: " << output_path << std::endl;
}

void decrypt_file(
    const std::string& input_path,
    const std::string& output_path,
    const std::string& password
) {
    std::ifstream in(input_path, std::ios::binary);
    if (!in.is_open()) {
        throw std::runtime_error("Не удалось открыть зашифрованный файл: " + input_path);
    }

    CryptoPP::SecByteBlock salt(SALT_SIZE);
    CryptoPP::SecByteBlock iv(CryptoPP::Twofish::BLOCKSIZE);
    CryptoPP::SecByteBlock key(CryptoPP::Twofish::MAX_KEYLENGTH);

    in.read(reinterpret_cast<char*>(salt.BytePtr()), static_cast<std::streamsize>(salt.size()));
    if (static_cast<size_t>(in.gcount()) != salt.size()) {
        throw std::runtime_error("Некорректный формат файла: не удалось прочитать соль.");
    }

    in.read(reinterpret_cast<char*>(iv.BytePtr()), static_cast<std::streamsize>(iv.size()));
    if (static_cast<size_t>(in.gcount()) != iv.size()) {
        throw std::runtime_error("Некорректный формат файла: не удалось прочитать вектор инициализации (IV).");
    }

    derive_key_from_password(password, salt, key);

    std::ofstream out(output_path, std::ios::binary);
    if (!out.is_open()) {
        throw std::runtime_error("Не удалось создать файл результата: " + output_path);
    }

    CryptoPP::CBC_Mode<CryptoPP::Twofish>::Decryption decryptor;
    decryptor.SetKeyWithIV(key.BytePtr(), key.size(), iv.BytePtr(), iv.size());

    CryptoPP::FileSource(
        in,
        true,
        new CryptoPP::StreamTransformationFilter(
            decryptor,
            new CryptoPP::FileSink(out)
        )
    );

    std::cout << "Файл успешно расшифрован: " << output_path << std::endl;
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        print_help(argv[0]);
        return 0;
    }

    std::string mode;
    std::string input_path;
    std::string output_path;
    std::string password;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            print_help(argv[0]);
            return 0;
        } else if (arg == "-m" || arg == "--mode") {
            if (i + 1 < argc) mode = argv[++i];
            else { std::cerr << "Ошибка: не указан режим работы.\n"; return 1; }
        } else if (arg == "-i" || arg == "--input") {
            if (i + 1 < argc) input_path = argv[++i];
            else { std::cerr << "Ошибка: не указан входной файл.\n"; return 1; }
        } else if (arg == "-o" || arg == "--output") {
            if (i + 1 < argc) output_path = argv[++i];
            else { std::cerr << "Ошибка: не указан выходной файл.\n"; return 1; }
        } else if (arg == "-p" || arg == "--password") {
            if (i + 1 < argc) password = argv[++i];
            else { std::cerr << "Ошибка: не указан пароль.\n"; return 1; }
        } else {
            std::cerr << "Ошибка: неизвестный параметр '" << arg << "'\n";
            print_help(argv[0]);
            return 1;
        }
    }

    if (mode.empty() || input_path.empty() || output_path.empty() || password.empty()) {
        std::cerr << "Ошибка: необходимо указать все обязательные параметры (-m, -i, -o, -p).\n";
        print_help(argv[0]);
        return 1;
    }

    try {
        if (mode == "enc") {
            encrypt_file(input_path, output_path, password);
        } else if (mode == "dec") {
            decrypt_file(input_path, output_path, password);
        } else {
            std::cerr << "Ошибка: недопустимый режим '" << mode << "'. Используйте 'enc' или 'dec'.\n";
            return 1;
        }
    } catch (const CryptoPP::Exception& e) {
        std::cerr << "Ошибка Crypto++ (возможно, неверный пароль или поврежденный файл): "
                  << e.what() << std::endl;
        return 1;
    } catch (const std::exception& e) {
        std::cerr << "Ошибка: " << e.what() << std::endl;
        return 1;
    }

    return 0;
}
