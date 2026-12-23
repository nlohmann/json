//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

/*
This file implements a driver for American Fuzzy Lop (afl-fuzz). It relies on
an implementation of the `LLVMFuzzerTestOneInput` function which processes a
passed byte array.

The input is read with `read` rather than from `std::cin`: in persistent mode, a
stream keeps its end-of-file state, so every input but the first would be empty.
*/

#include <vector>    // for vector
#include <cstdint>   // for uint8_t
#include <unistd.h>  // for read, ssize_t, STDIN_FILENO

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);

int main()
{
#ifdef __AFL_HAVE_MANUAL_CONTROL
    while (__AFL_LOOP(1000))
    {
#endif
        // copy stdin to byte vector
        std::vector<uint8_t> vec;
        uint8_t buffer[4096];
        ssize_t count = 0;
        // flawfinder: ignore (reads at most sizeof(buffer) bytes)
        while ((count = read(STDIN_FILENO, buffer, sizeof(buffer))) > 0)
        {
            vec.insert(vec.end(), buffer, buffer + count);
        }

        LLVMFuzzerTestOneInput(vec.data(), vec.size());
#ifdef __AFL_HAVE_MANUAL_CONTROL
    }
#endif
}
