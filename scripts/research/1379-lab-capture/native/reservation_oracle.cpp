// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
//
// Reads one reservation file on stdin and prints the verdict of the C++ lab
// parser, book2lab::parse_reservation: "valid" or "invalid". Exits 0 with a
// verdict, 1 when stdin cannot be read. Built with
// ../../1379-lab-discovery/lab/lab_contract.cpp; the fixtures under
// fixtures/reservation/ are compared with validity.txt.

#include <cstdio>
#include <iostream>
#include <iterator>
#include <string>

#include "lab_contract.h"

int main()
{
    std::string text((std::istreambuf_iterator<char>(std::cin)), std::istreambuf_iterator<char>());
    if (std::cin.bad()) {
        std::fputs("reservation_oracle: cannot read stdin\n", stderr);
        return 1;
    }
    std::puts(book2lab::parse_reservation(text) ? "valid" : "invalid");
    return 0;
}
