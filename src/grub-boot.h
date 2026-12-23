/*
 *   This program is free software; you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation; either version 2 of the License, or
 *   (at your option) any later version.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with this program; if not, write to the Free Software
 *   Foundation, Inc., 675 Mass Ave, Cambridge, MA 02139, USA.
 */

#ifndef GRUB_BOOT_H
#define GRUB_BOOT_H

#include "eventlog.h"

/*
 * Rewrite the grub events of the event log so that they describe booting
 * the default entry of the current grub.cfg, rather than the entry that was
 * booted last time. Returns false (leaving the events untouched) if the
 * boot flow cannot be predicted reliably.
 *
 * Nothing is done if processing stops (at stop_event, if given) before grub
 * starts a kernel.
 */
extern bool	grub_predict_default_boot(tpm_event_t *event_log, const tpm_event_t *stop_event,
				tpm_event_log_rehash_ctx_t *ctx);

#endif /* GRUB_BOOT_H */
