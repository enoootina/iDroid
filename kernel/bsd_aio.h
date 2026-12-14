// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "trap.h"
namespace idroid::trap {
Sys aio_call(int n, const uint64_t* a);
bool aio_private_fd(int fd);
void aio_before_close(int fd);
void aio_before_fork();
void aio_after_fork(bool child);
void aio_reset_exec();
}
