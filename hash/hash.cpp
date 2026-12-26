#include <iostream>
#include <fstream>
#include <string>
#include <stdexcept>

#include <cryptopp/cryptlib.h>
#include <cryptopp/sha.h>
#include <cryptopp/hex.h>
#include <cryptopp/files.h>
#include <cryptopp/filters.h>

void print_help(const char* prog_name) {
    std::cout << "Программа вычисления хэш-суммы файла (SHA-224)\n"
              << "Использование:\n"
              << "  " << prog_name << " -f <файл> [-u]\n"
              << "  " << prog_name << " <файл> [-u]\n\n"
              << "Параметры:\n"
              << "  -f, --file <путь>   Путь к файлу для хэширования (обязательный)\n"
              << "  -u, --upper         Вывод хэш-суммы в верхнем регистре\n"
              << "  -h, --help          Вывод данной справки\n\n"
              << "Примеры запуска:\n"
              << "  " << prog_name << " -f test.txt\n"
              << "  " << prog_name << " test.txt --upper\n";
}

std::string compute_sha224(const std::string& filename, bool uppercase) {
    std::ifstream file(filename, std::ios::binary);
    if (!file.is_open()) {
        throw std::runtime_error("Не удалось открыть файл: " + filename);
    }

    CryptoPP::SHA224 hash;
    std::string digest;

    CryptoPP::FileSource(
        file,
        true,
        new CryptoPP::HashFilter(
            hash,
            new CryptoPP::HexEncoder(
                new CryptoPP::StringSink(digest),
                uppercase
            )
        )
    );

    return digest;
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        print_help(argv[0]);
        return 0;
    }

    std::string filename;
    bool uppercase = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            print_help(argv[0]);
            return 0;
        } else if (arg == "-f" || arg == "--file") {
            if (i + 1 < argc) {
                filename = argv[++i];
            } else {
                std::cerr << "Ошибка: не указан путь к файлу после параметра " << arg << "\n";
                return 1;
            }
        } else if (arg == "-u" || arg == "--upper") {
            uppercase = true;
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "Ошибка: неизвестный параметр '" << arg << "'\n";
            print_help(argv[0]);
            return 1;
        } else if (filename.empty()) {
            filename = arg;
        } else {
            std::cerr << "Ошибка: лишний аргумент '" << arg << "'\n";
            return 1;
        }
    }

    if (filename.empty()) {
        std::cerr << "Ошибка: не задан файл для хэширования.\n";
        print_help(argv[0]);
        return 1;
    }

    try {
        std::string digest = compute_sha224(filename, uppercase);
        std::cout << "SHA-224 (" << filename << "): " << digest << std::endl;
    } catch (const CryptoPP::Exception& e) {
        std::cerr << "Ошибка Crypto++: " << e.what() << std::endl;
        return 1;
    } catch (const std::exception& e) {
        std::cerr << "Ошибка: " << e.what() << std::endl;
        return 1;
    }

    return 0;
}
