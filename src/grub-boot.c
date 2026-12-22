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

/*
 * Predict the grub events of the next boot from the current grub.cfg.
 *
 * The event log records the commands grub executed while booting the
 * previous time. After a kernel update, the next boot differs from that in
 * the menu entries grub measures, in the kernel and initrd it loads, and
 * possibly in the entry that gets booted (eg when the last boot went through
 * the "Advanced options" submenu). We rebuild those events from grub.cfg,
 * assuming the default menu entry is booted.
 *
 * Only plain grub.cfg files as written by grub-mkconfig are understood. Any
 * construct that would require a real script interpreter makes us give up,
 * leaving the event log untouched.
 */

#include <ctype.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "grub-boot.h"
#include "bufparser.h"
#include "runtime.h"
#include "util.h"

struct words {
	char **		w;
	unsigned int	count;
	unsigned int	max;
};

static void
words_free(struct words *words)
{
	unsigned int i;

	for (i = 0; i < words->count; ++i)
		free(words->w[i]);
	free(words->w);
	memset(words, 0, sizeof(*words));
}

static void
words_add(struct words *words, char *word)
{
	if (words->count == words->max) {
		words->max = words->max? 2 * words->max : 16;
		words->w = realloc(words->w, words->max * sizeof(char *));
		if (words->w == NULL)
			fatal("out of memory\n");
	}
	words->w[words->count++] = word;
}

/* Join words starting at the given index with a single blank */
static char *
words_join(const struct words *words, unsigned int first)
{
	size_t len = 1;
	unsigned int i;
	char *result, *s;

	for (i = first; i < words->count; ++i)
		len += strlen(words->w[i]) + 1;

	result = s = malloc(len);
	if (result == NULL)
		fatal("out of memory\n");
	*s = '\0';

	for (i = first; i < words->count; ++i) {
		if (i > first)
			*s++ = ' ';
		s += sprintf(s, "%s", words->w[i]);
	}
	return result;
}

struct sbuf {
	char *		data;
	size_t		len;
	size_t		max;
};

static void
sbuf_append(struct sbuf *sb, const char *s, size_t n)
{
	if (sb->len + n + 1 > sb->max) {
		sb->max = 2 * (sb->len + n + 1);
		sb->data = realloc(sb->data, sb->max);
		if (sb->data == NULL)
			fatal("out of memory\n");
	}
	memcpy(sb->data + sb->len, s, n);
	sb->len += n;
	sb->data[sb->len] = '\0';
}

static char *
sbuf_take(struct sbuf *sb)
{
	char *result = sb->data;

	if (result == NULL)
		result = strdup("");
	memset(sb, 0, sizeof(*sb));
	return result;
}

#define MENUENTRY_ID_VARIABLE	"$menuentry_id_option"

/*
 * Split a command into words the way grub does before it measures the command.
 * For a menu entry header, we stop at the opening brace and expand the
 * variable that grub-mkconfig uses for the --id option.
 *
 * Returns a pointer to the character that ended the command, or NULL if the
 * line uses a feature we do not handle (variables, command lists, ...).
 */
static const char *
grub_split_words(const char *p, bool header, struct words *out)
{
	for (;;) {
		struct sbuf word = { 0 };

		while (*p == ' ' || *p == '\t')
			++p;

		if (*p == '\0' || *p == '\n' || (header && *p == '{'))
			return p;

		if (*p == '#') {
			while (*p && *p != '\n')
				++p;
			return p;
		}

		while (*p && !isspace((unsigned char) *p) && !(header && *p == '{')) {
			if (*p == '\'') {
				const char *end = strchr(p + 1, '\'');

				if (end == NULL)
					goto failed;
				sbuf_append(&word, p + 1, end - p - 1);
				p = end + 1;
			} else
			if (*p == '"') {
				for (++p; *p != '"'; ++p) {
					if (*p == '\0' || *p == '$')
						goto failed;
					if (*p == '\\' && strchr("$\"\\", p[1]))
						++p;
					sbuf_append(&word, p, 1);
				}
				++p;
			} else
			if (*p == '\\') {
				if (p[1] == '\0' || p[1] == '\n')
					goto failed;
				sbuf_append(&word, p + 1, 1);
				p += 2;
			} else
			if (*p == '$') {
				size_t len = sizeof(MENUENTRY_ID_VARIABLE) - 1;

				if (!header || strncmp(p, MENUENTRY_ID_VARIABLE, len)
				 || isalnum((unsigned char) p[len]) || p[len] == '_')
					goto failed;
				sbuf_append(&word, "--id", 4);
				p += len;
			} else
			if (strchr(";&|<>`", *p)) {
				goto failed;
			} else {
				sbuf_append(&word, p, 1);
				++p;
			}
		}

		words_add(out, sbuf_take(&word));
		continue;

failed:
		free(word.data);
		return NULL;
	}
}

typedef struct grub_entry {
	bool		is_submenu;
	char *		title;
	char *		id;
	char *		header;		/* what grub measures, up to the opening brace */
	char *		command;	/* the complete measured command */
	char *		body;
} grub_entry_t;

struct grub_entries {
	grub_entry_t *	entry;
	unsigned int	count;
};

static void
grub_entries_free(struct grub_entries *list)
{
	unsigned int i;

	for (i = 0; i < list->count; ++i) {
		free(list->entry[i].title);
		free(list->entry[i].id);
		free(list->entry[i].header);
		free(list->entry[i].command);
		free(list->entry[i].body);
	}
	free(list->entry);
	memset(list, 0, sizeof(*list));
}

/* Skip a quoted string or a comment. Returns NULL if p does not start one. */
static const char *
skip_quoted(const char *p)
{
	if (*p == '\'') {
		p = strchr(p + 1, '\'');
		return p? p + 1 : NULL;
	}
	if (*p == '"') {
		for (++p; *p != '"'; ++p) {
			if (*p == '\0')
				return NULL;
			if (*p == '\\' && p[1])
				++p;
		}
		return p + 1;
	}
	return NULL;
}

/* p points to the first character after an opening brace. Returns the closing brace. */
static const char *
find_closing_brace(const char *p)
{
	unsigned int depth = 1;
	bool bol = false;

	while (*p) {
		const char *next;

		if (*p == '\n') {
			bol = true;
			++p;
			continue;
		}
		if (bol && (*p == ' ' || *p == '\t')) {
			++p;
			continue;
		}
		if (bol && *p == '#') {
			while (*p && *p != '\n')
				++p;
			continue;
		}
		bol = false;

		if (*p == '\'' || *p == '"') {
			if (!(next = skip_quoted(p)))
				return NULL;
			p = next;
			continue;
		}
		if (*p == '\\' && p[1]) {
			p += 2;
			continue;
		}
		if (*p == '{')
			++depth;
		else if (*p == '}' && --depth == 0)
			return p;
		++p;
	}
	return NULL;
}

static const char *
find_opening_brace(const char *p)
{
	while (*p) {
		const char *next;

		if (*p == '\'' || *p == '"') {
			if (!(next = skip_quoted(p)))
				return NULL;
			p = next;
			continue;
		}
		if (*p == '{')
			return p;
		++p;
	}
	return NULL;
}

static bool
starts_with_keyword(const char *p, const char *keyword)
{
	size_t len = strlen(keyword);

	return !strncmp(p, keyword, len) && (p[len] == ' ' || p[len] == '\t');
}

static void
grub_entry_find_title_and_id(grub_entry_t *entry, const struct words *words)
{
	unsigned int i;

	for (i = 0; i < words->count; ++i) {
		const char *w = words->w[i];

		if (!strcmp(w, "--id") && i + 1 < words->count)
			assign_string(&entry->id, words->w[++i]);
		else if ((!strcmp(w, "--class") || !strcmp(w, "--users") || !strcmp(w, "--hotkey"))
		      && i + 1 < words->count)
			++i;
		else if (!strncmp(w, "--", 2))
			;
		else if (entry->title == NULL)
			assign_string(&entry->title, w);
	}
}

/*
 * Parse one menuentry or submenu command; p points to its keyword.
 * Returns a pointer past the closing brace, or NULL.
 */
static const char *
grub_parse_entry(const char *p, struct grub_entries *list)
{
	const char *keyword = p, *open_brace, *close_brace, *end;
	grub_entry_t *entry;
	struct words words = { 0 };
	struct sbuf command = { 0 };
	char *header;

	if (!(open_brace = find_opening_brace(p)) || !(close_brace = find_closing_brace(open_brace + 1)))
		return NULL;

	while (*p != ' ' && *p != '\t')
		++p;

	end = grub_split_words(p, true, &words);

	list->entry = realloc(list->entry, (list->count + 1) * sizeof(*list->entry));
	if (list->entry == NULL)
		fatal("out of memory\n");
	entry = &list->entry[list->count++];
	memset(entry, 0, sizeof(*entry));
	entry->is_submenu = starts_with_keyword(keyword, "submenu");

	/* An entry we cannot split stays in the list without a command, so that we
	 * notice if we ever need it. */
	if (end == open_brace) {
		grub_entry_find_title_and_id(entry, &words);

		header = words_join(&words, 0);
		sbuf_append(&command, keyword, p - keyword);
		sbuf_append(&command, " ", 1);
		sbuf_append(&command, header, strlen(header));
		entry->header = strdup(command.data);
		sbuf_append(&command, " {", 2);
		sbuf_append(&command, open_brace + 1, close_brace - open_brace);
		entry->command = sbuf_take(&command);
		free(header);

		entry->body = strndup(open_brace + 1, close_brace - open_brace - 1);
	}

	words_free(&words);
	return close_brace + 1;
}

/* Find the menu entries that are defined outside of any function or submenu */
static bool
grub_parse_entries(const char *text, struct grub_entries *list)
{
	const char *p = text;
	unsigned int depth = 0;
	bool bol = true;

	while (*p) {
		const char *next;

		if (*p == '\n') {
			bol = true;
			++p;
			continue;
		}
		if (bol && (*p == ' ' || *p == '\t')) {
			++p;
			continue;
		}
		if (bol && *p == '#') {
			while (*p && *p != '\n')
				++p;
			continue;
		}

		if (bol && depth == 0 && (starts_with_keyword(p, "menuentry") || starts_with_keyword(p, "submenu"))) {
			if (!(p = grub_parse_entry(p, list)))
				return false;
			bol = false;
			continue;
		}
		bol = false;

		if (*p == '\'' || *p == '"') {
			if (!(next = skip_quoted(p)))
				return false;
			p = next;
			continue;
		}
		if (*p == '\\' && p[1]) {
			p += 2;
			continue;
		}
		if (*p == '{')
			++depth;
		else if (*p == '}' && depth)
			--depth;
		++p;
	}

	return true;
}

static char *
grub_env_get(const char *env, const char *name)
{
	size_t len = strlen(name);
	const char *p = env;

	while (*p) {
		const char *eol = strchr(p, '\n');

		if (eol == NULL)
			eol = p + strlen(p);
		if (*p != '#' && !strncmp(p, name, len) && p[len] == '=')
			return strndup(p + len + 1, eol - (p + len + 1));
		p = *eol? eol + 1 : eol;
	}
	return NULL;
}

/* Find a "set default=VALUE" line that does not refer to a variable */
static char *
grub_cfg_literal_default(const char *cfg)
{
	const char *p;

	for (p = cfg; p && *p; p = strchr(p, '\n')? strchr(p, '\n') + 1 : NULL) {
		struct words words = { 0 };
		char *value = NULL;
		const char *q = p;

		while (*q == ' ' || *q == '\t')
			++q;
		if (strncmp(q, "set default=", 12))
			continue;

		if (grub_split_words(q + 4, false, &words) && words.count == 1
		 && !strncmp(words.w[0], "default=", 8))
			value = strdup(words.w[0] + 8);
		words_free(&words);
		if (value)
			return value;
	}
	return NULL;
}

static const grub_entry_t *
grub_select_default_entry(const char *cfg, const char *env, const struct grub_entries *list,
		const char **why)
{
	char *spec = grub_cfg_literal_default(cfg);
	const grub_entry_t *result = NULL;
	unsigned int i;

	if (spec == NULL && strstr(cfg, "${next_entry}"))
		spec = grub_env_get(env, "next_entry");
	if ((spec == NULL || *spec == '\0') && strstr(cfg, "${saved_entry}")) {
		free(spec);
		spec = grub_env_get(env, "saved_entry");
	}

	if (spec == NULL || *spec == '\0') {
		if (list->count)
			result = &list->entry[0];
	} else
	if (strspn(spec, "0123456789") == strlen(spec)) {
		unsigned long index = strtoul(spec, NULL, 10);

		if (index < list->count)
			result = &list->entry[index];
	} else
	if (strchr(spec, '>')) {
		*why = "the default entry is in a submenu";
	} else {
		for (i = 0; i < list->count && result == NULL; ++i) {
			if ((list->entry[i].id && !strcmp(list->entry[i].id, spec))
			 || (list->entry[i].title && !strcmp(list->entry[i].title, spec)))
				result = &list->entry[i];
		}
	}

	if (result && result->is_submenu) {
		*why = "the default menu entry is a submenu";
		result = NULL;
	} else
	if (result && result->command == NULL) {
		*why = "unable to parse the default menu entry";
		result = NULL;
	}
	if (result == NULL && *why == NULL)
		*why = "cannot find the default menu entry";

	free(spec);
	return result;
}

/*
 * Event helpers
 */
static const tpm_parsed_event_t *
grub_parsed(const tpm_event_t *ev)
{
	const tpm_parsed_event_t *parsed = ev->__parsed;

	if (parsed == NULL || parsed->event_type != TPM2_EVENT_IPL)
		return NULL;
	return parsed;
}

static bool
is_grub_command(const tpm_event_t *ev, unsigned int subtype)
{
	const tpm_parsed_event_t *parsed = grub_parsed(ev);

	return parsed && ev->pcr_index == 8 && parsed->event_subtype == subtype
		&& parsed->grub_command.string != NULL;
}

static bool
is_grub_file(const tpm_event_t *ev)
{
	const tpm_parsed_event_t *parsed = grub_parsed(ev);

	return parsed && ev->pcr_index == 9 && parsed->event_subtype == GRUB_EVENT_FILE
		&& parsed->grub_file.path != NULL;
}

static bool
command_is(const tpm_event_t *ev, const char *name)
{
	size_t len = strlen(name);

	return is_grub_command(ev, GRUB_EVENT_COMMAND)
		&& !strncmp(ev->__parsed->grub_command.string, name, len)
		&& ev->__parsed->grub_command.string[len] == ' ';
}

static bool
is_menu_definition(const tpm_event_t *ev)
{
	return command_is(ev, "menuentry") || command_is(ev, "submenu");
}

static bool
path_ends_with(const char *path, const char *tail)
{
	size_t plen = strlen(path), tlen = strlen(tail);

	return plen >= tlen && !strcmp(path + plen - tlen, tail);
}

/*
 * Changes are collected first, and only applied if the whole flow can be rebuilt.
 */
struct grub_edit {
	tpm_event_t *	ev;
	bool		skip;
	char *		string;
	char *		path;
};

struct grub_plan {
	struct grub_edit *edit;
	unsigned int	count;
	const char *	why;
};

static struct grub_edit *
plan_edit(struct grub_plan *plan, tpm_event_t *ev)
{
	struct grub_edit *edit;
	unsigned int i;

	for (i = 0; i < plan->count; ++i) {
		if (plan->edit[i].ev == ev)
			return &plan->edit[i];
	}

	plan->edit = realloc(plan->edit, (plan->count + 1) * sizeof(*plan->edit));
	if (plan->edit == NULL)
		fatal("out of memory\n");
	edit = &plan->edit[plan->count++];
	memset(edit, 0, sizeof(*edit));
	edit->ev = ev;
	return edit;
}

static void
plan_set_string(struct grub_plan *plan, tpm_event_t *ev, const char *string)
{
	if (strcmp(ev->__parsed->grub_command.string, string))
		assign_string(&plan_edit(plan, ev)->string, string);
}

static void
plan_set_path(struct grub_plan *plan, tpm_event_t *ev, const char *path)
{
	if (strcmp(ev->__parsed->grub_file.path, path))
		assign_string(&plan_edit(plan, ev)->path, path);
}

static void
plan_destroy(struct grub_plan *plan)
{
	unsigned int i;

	for (i = 0; i < plan->count; ++i) {
		free(plan->edit[i].string);
		free(plan->edit[i].path);
	}
	free(plan->edit);
	memset(plan, 0, sizeof(*plan));
}

static void
plan_apply(struct grub_plan *plan)
{
	unsigned int i;

	for (i = 0; i < plan->count; ++i) {
		struct grub_edit *edit = &plan->edit[i];
		tpm_parsed_event_t *parsed = edit->ev->__parsed;

		if (edit->skip) {
			debug("grub: skipping %s\n", parsed->grub_command.string);
			edit->ev->rehash_strategy = EVENT_STRATEGY_NO_ACTION;
			continue;
		}
		if (edit->string) {
			debug("grub: replacing event %u with \"%.100s\"\n", edit->ev->event_index, edit->string);
			assign_string(&parsed->grub_command.string, edit->string);
		}
		if (edit->path) {
			debug("grub: replacing path of event %u with %s\n", edit->ev->event_index, edit->path);
			assign_string(&parsed->grub_file.path, edit->path);
		}
	}
}

/* Extract the value of the --id option from a measured menu entry command */
static char *
measured_entry_id(const char *command)
{
	const char *brace = strchr(command, '{'), *p, *end;

	for (p = command; brace && (p = strstr(p, " --id ")) != NULL && p < brace; ) {
		p += 6;
		for (end = p; *end && !isspace((unsigned char) *end); ++end)
			;
		return strndup(p, end - p);
	}
	return NULL;
}

static bool
header_matches(const char *measured, const char *header)
{
	const char *brace = strstr(measured, " {");

	return brace && strlen(header) == (size_t) (brace - measured)
		&& !strncmp(measured, header, brace - measured);
}

/*
 * The menu entries that grub-mkconfig put into grub.cfg are measured when grub
 * parses the file. Rebuild them from the current file.
 */
static bool
plan_menu_definitions(struct grub_plan *plan, tpm_event_t *first, tpm_event_t *stop,
		const struct grub_entries *list, const grub_entry_t *default_entry)
{
	unsigned int i;
	tpm_event_t *ev;

	for (i = 0; i < list->count; ++i) {
		const grub_entry_t *entry = &list->entry[i];
		bool found = false;

		/* Entries can be conditional (eg the firmware setup), so only
		 * insist on the ones that we need. */
		if (entry->id == NULL || entry->command == NULL) {
			if (entry == default_entry) {
				plan->why = "cannot identify the default menu entry";
				return false;
			}
			continue;
		}

		for (ev = first; ev != stop; ev = ev->next) {
			char *id;

			if (!is_menu_definition(ev))
				continue;
			if (!(id = measured_entry_id(ev->__parsed->grub_command.string)))
				continue;
			if (!strcmp(id, entry->id)) {
				found = true;
				if (!header_matches(ev->__parsed->grub_command.string, entry->header)) {
					plan->why = "a menu entry header differs from the measured one";
					free(id);
					return false;
				}
				plan_set_string(plan, ev, entry->command);
			}
			free(id);
		}

		if (!found && entry == default_entry) {
			plan->why = "the default menu entry was not measured by the previous boot";
			return false;
		}
	}
	return true;
}

struct body_item {
	char		name[8];
	tpm_event_t *	ev;
	struct words	words;
	unsigned int	group;		/* the if block it is in, counting from 1; 0 if none */
	unsigned int	branch;		/* the branch of that block */
};

struct body_items {
	struct body_item *item;
	unsigned int	count;
	unsigned int *	branches;	/* the number of branches of each if block */
	unsigned int	groups;
};

static struct body_item *
body_items_add(struct body_items *items, const char *name)
{
	struct body_item *item;

	items->item = realloc(items->item, (items->count + 1) * sizeof(*items->item));
	if (items->item == NULL)
		fatal("out of memory\n");
	item = &items->item[items->count++];
	memset(item, 0, sizeof(*item));
	snprintf(item->name, sizeof(item->name), "%s", name);
	return item;
}

static void
body_items_free(struct body_items *items)
{
	unsigned int i;

	for (i = 0; i < items->count; ++i)
		words_free(&items->item[i].words);
	free(items->item);
	free(items->branches);
	memset(items, 0, sizeof(*items));
}

static const char *interesting_commands[] = { "echo", "search", "linux", "initrd", NULL };

static const char *
interesting_command_name(const char *line, size_t len)
{
	unsigned int i;

	for (i = 0; interesting_commands[i]; ++i) {
		if (strlen(interesting_commands[i]) == len && !strncmp(line, interesting_commands[i], len))
			return interesting_commands[i];
	}
	return NULL;
}

/* Does the if command on this line also end on it? */
static bool
is_one_line_if(const char *p, const char *eol)
{
	while (eol > p && isspace((unsigned char) eol[-1]))
		--eol;
	return eol - p > 2 && !strncmp(eol - 2, "fi", 2) && strchr(" \t;", eol[-3]);
}

static bool
is_keyword(const char *p, size_t len, const char *keyword)
{
	return strlen(keyword) == len && !strncmp(p, keyword, len);
}

/*
 * The commands of the menu entry that we need to adjust, up to the initrd.
 * A command in an if block is recorded with the branch it is in, since only
 * one branch runs. Which one is decided later by comparing with the event log.
 */
static bool
body_collect_new(struct grub_plan *plan, const grub_entry_t *entry, struct body_items *items)
{
	const char *p = entry->body;
	unsigned int depth = 0, group = 0, branch = 0;
	bool has_else = false, seen_initrd = false;

	while (*p) {
		const char *eol = strchr(p, '\n'), *name;
		size_t len;

		if (eol == NULL)
			eol = p + strlen(p);

		while (p < eol && (*p == ' ' || *p == '\t'))
			++p;
		for (len = 0; p + len < eol && (isalnum((unsigned char) p[len]) || p[len] == '_'); ++len)
			;

		if (is_keyword(p, len, "if") && !is_one_line_if(p, eol)) {
			if (depth++ == 0) {
				group = ++items->groups;
				items->branches = realloc(items->branches, group * sizeof(*items->branches));
				if (items->branches == NULL)
					fatal("out of memory\n");
				items->branches[group - 1] = 1;
				branch = 0;
				has_else = false;
			}
		} else
		if (depth == 1 && (is_keyword(p, len, "else") || is_keyword(p, len, "elif"))) {
			items->branches[group - 1] = ++branch + 1;
			has_else = is_keyword(p, len, "else");
		} else
		if (depth > 0 && is_keyword(p, len, "fi")) {
			if (--depth == 0) {
				/* Without else, nothing runs if the condition is false */
				if (!has_else)
					items->branches[group - 1]++;
				group = 0;
			}
		} else
		if ((name = interesting_command_name(p, len)) != NULL) {
			struct body_item *item;
			char *line;

			if (depth > 1) {
				plan->why = "the default menu entry has nested conditions";
				return false;
			}

			item = body_items_add(items, name);
			item->group = group;
			item->branch = branch;

			line = strndup(p, eol - p);
			if (grub_split_words(line, false, &item->words) == NULL) {
				free(line);
				plan->why = "the default menu entry uses variables or shell syntax";
				return false;
			}
			free(line);

			if (!strcmp(name, "initrd"))
				seen_initrd = true;
		}

		p = *eol? eol + 1 : eol;
		if (seen_initrd && depth == 0)
			return true;
	}

	if (depth != 0) {
		plan->why = "the default menu entry has an unterminated condition";
		return false;
	}
	return true;
}

/* The same commands in the event log, starting after the setparams event */
static void
body_collect_old(tpm_event_t *start, struct body_items *items)
{
	tpm_event_t *ev;

	for (ev = start->next; ev; ev = ev->next) {
		if (ev->event_type == TPM2_EVENT_EVENT_TAG)
			break;

		if (is_grub_command(ev, GRUB_EVENT_COMMAND_LINUX)) {
			body_items_add(items, "linux")->ev = ev;
		} else
		if (is_grub_command(ev, GRUB_EVENT_COMMAND_INITRD)) {
			body_items_add(items, "initrd")->ev = ev;
			break;
		} else
		if (command_is(ev, "echo")) {
			body_items_add(items, "echo")->ev = ev;
		} else
		if (command_is(ev, "search")) {
			body_items_add(items, "search")->ev = ev;
		}
	}
}

static tpm_event_t *
find_next(tpm_event_t *ev, bool (*match)(const tpm_event_t *, const void *), const void *arg)
{
	for (ev = ev->next; ev; ev = ev->next) {
		if (match(ev, arg))
			return ev;
	}
	return NULL;
}

static bool
match_file_path(const tpm_event_t *ev, const void *arg)
{
	return is_grub_file(ev) && !strcmp(ev->__parsed->grub_file.path, (const char *) arg);
}

static bool
match_kernel_cmdline(const tpm_event_t *ev, const void *arg)
{
	return is_grub_command(ev, GRUB_EVENT_KERNEL_CMDLINE);
}

static bool
match_kernel_bsa(const tpm_event_t *ev, const void *arg)
{
	return ev->pcr_index == 4 && ev->event_type == TPM2_EFI_BOOT_SERVICES_APPLICATION
		&& ev->__parsed && ev->__parsed->efi_bsa_event.efi_application == NULL;
}

/* The file operand of a measured linux or initrd command */
static char *
measured_file_operand(const char *command)
{
	const char *p = strchr(command, ' '), *end;

	if (p == NULL)
		return NULL;
	while (*p == ' ')
		++p;
	for (end = p; *end && *end != ' '; ++end)
		;
	return (end == p)? NULL : strndup(p, end - p);
}

static bool
plan_kernel(struct grub_plan *plan, struct body_item *old, struct body_item *new,
		tpm_event_log_rehash_ctx_t *ctx)
{
	char *old_path = measured_file_operand(old->ev->__parsed->grub_command.string);
	char *command = NULL, *cmdline = NULL;
	const char *path;
	tpm_event_t *cmdline_ev, *file_ev, *bsa_ev;
	bool ok = false;

	if (new->words.count < 2 || new->words.w[1][0] != '/' || old_path == NULL || old_path[0] != '/') {
		plan->why = "unsupported linux command";
		goto out;
	}
	path = new->words.w[1];

	if (!(cmdline_ev = find_next(old->ev, match_kernel_cmdline, NULL))) {
		plan->why = "the event log has no kernel command line event";
		goto out;
	}

	command = words_join(&new->words, 0);
	cmdline = words_join(&new->words, 1);
	plan_set_string(plan, old->ev, command);

	if (strcmp(cmdline_ev->__parsed->grub_command.string, cmdline)) {
		assign_string(&ctx->grub_cmdline, cmdline);
		plan_set_string(plan, cmdline_ev, cmdline);
	}

	if (strcmp(old_path, path)) {
		if (!(file_ev = find_next(old->ev, match_file_path, old_path))) {
			plan->why = "the event log has no event for loading the kernel";
			goto out;
		}
		plan_set_path(plan, file_ev, path);

		if ((bsa_ev = find_next(file_ev, match_kernel_bsa, NULL)) != NULL) {
			ctx->grub_kernel_event = bsa_ev;
			assign_string(&ctx->grub_kernel_path, path);
		}
	}
	ok = true;

out:
	free(old_path);
	free(command);
	free(cmdline);
	return ok;
}

static bool
plan_initrd(struct grub_plan *plan, struct body_item *old, struct body_item *new)
{
	char *old_path = measured_file_operand(old->ev->__parsed->grub_command.string);
	char *command = NULL;
	tpm_event_t *file_ev;
	bool ok = false;

	if (new->words.count != 2 || new->words.w[1][0] != '/' || old_path == NULL || old_path[0] != '/') {
		plan->why = "unsupported initrd command";
		goto out;
	}

	command = words_join(&new->words, 0);
	plan_set_string(plan, old->ev, command);

	if (strcmp(old_path, new->words.w[1])) {
		if (!(file_ev = find_next(old->ev, match_file_path, old_path))) {
			plan->why = "the event log has no event for loading the initrd";
			goto out;
		}
		plan_set_path(plan, file_ev, new->words.w[1]);
	}
	ok = true;

out:
	free(old_path);
	free(command);
	return ok;
}

/* linux and initrd change with a kernel update, so they cannot tell the branches apart */
static bool
body_item_is_adjusted(const struct body_item *item)
{
	return !strcmp(item->name, "linux") || !strcmp(item->name, "initrd");
}

struct body_alignment {
	unsigned int *	best;		/* for each old item, the index of its new item */
	unsigned int	best_score;
	unsigned int	best_count;	/* how many alignments reached the best score */
};

/* How many commands are already exactly the ones in the event log */
static unsigned int
body_alignment_score(const struct body_items *old, const struct body_items *new, const unsigned int *chosen)
{
	unsigned int i, score = 0;

	for (i = 0; i < old->count; ++i) {
		const struct body_item *o = &old->item[i];
		char *command;

		if (body_item_is_adjusted(o))
			continue;
		command = words_join(&new->item[chosen[i]].words, 0);
		if (!strcmp(o->ev->__parsed->grub_command.string, command))
			++score;
		free(command);
	}
	return score;
}

/*
 * Find the ways to pick one branch of each if block so that the commands that
 * run are the ones in the event log. The first i new items are decided, and
 * the first j old ones matched.
 */
static void
body_align(const struct body_items *old, const struct body_items *new,
		unsigned int i, unsigned int j, unsigned int *chosen, unsigned int nchosen,
		struct body_alignment *result)
{
	const struct body_item *n;
	unsigned int end, b;

	if (i == new->count) {
		if (j == old->count) {
			unsigned int score = body_alignment_score(old, new, chosen);

			if (result->best_count == 0 || score > result->best_score) {
				memcpy(result->best, chosen, old->count * sizeof(*chosen));
				result->best_score = score;
				result->best_count = 1;
			} else if (score == result->best_score) {
				result->best_count++;
			}
		}
		return;
	}

	n = &new->item[i];
	if (n->group == 0) {
		if (j < old->count && !strcmp(old->item[j].name, n->name)) {
			chosen[nchosen] = i;
			body_align(old, new, i + 1, j + 1, chosen, nchosen + 1, result);
		}
		return;
	}

	for (end = i; end < new->count && new->item[end].group == n->group; ++end)
		;
	for (b = 0; b < new->branches[n->group - 1]; ++b) {
		unsigned int k = j, m = nchosen, x;

		for (x = i; x < end; ++x) {
			if (new->item[x].branch != b)
				continue;
			if (k >= old->count || strcmp(old->item[k].name, new->item[x].name))
				break;
			chosen[m++] = x;
			++k;
		}
		if (x == end)
			body_align(old, new, end, k, chosen, m, result);
	}
}

static bool
plan_entry_body(struct grub_plan *plan, tpm_event_t *setparams, const grub_entry_t *entry,
		tpm_event_log_rehash_ctx_t *ctx)
{
	struct body_items old = { 0 }, new = { 0 };
	struct body_alignment alignment = { 0 };
	unsigned int *chosen = NULL;
	unsigned int i;
	bool ok = false;

	body_collect_old(setparams, &old);
	if (!body_collect_new(plan, entry, &new))
		goto out;

	chosen = calloc(new.count + 1, sizeof(*chosen));
	alignment.best = calloc(old.count + 1, sizeof(*alignment.best));
	if (chosen == NULL || alignment.best == NULL)
		fatal("out of memory\n");

	body_align(&old, &new, 0, 0, chosen, 0, &alignment);
	if (alignment.best_count == 0) {
		plan->why = "the default menu entry runs different commands than the previous boot";
		goto out;
	}
	if (alignment.best_count > 1) {
		plan->why = "cannot tell which branch of a condition in the default menu entry ran in the previous boot";
		goto out;
	}

	for (i = 0; i < old.count; ++i) {
		struct body_item *o = &old.item[i], *n = &new.item[alignment.best[i]];

		if (!strcmp(o->name, "linux")) {
			if (!plan_kernel(plan, o, n, ctx))
				goto out;
		} else
		if (!strcmp(o->name, "initrd")) {
			if (!plan_initrd(plan, o, n))
				goto out;
		} else {
			char *command = words_join(&n->words, 0);

			plan_set_string(plan, o->ev, command);
			free(command);
		}
	}

	ok = true;

out:
	free(chosen);
	free(alignment.best);
	body_items_free(&old);
	body_items_free(&new);
	return ok;
}

static char *
read_text_file(const char *path)
{
	buffer_t *bp = runtime_read_boot_file(path);
	unsigned int len;
	char *text;

	if (bp == NULL)
		return NULL;

	len = buffer_available(bp);
	text = malloc(len + 1);
	if (text == NULL)
		fatal("out of memory\n");
	memcpy(text, buffer_read_pointer(bp), len);
	text[len] = '\0';
	buffer_free(bp);
	return text;
}

static bool
plan_navigation(struct grub_plan *plan, tpm_event_t *first, tpm_event_t *last, const grub_entry_t *entry)
{
	tpm_event_t *ev;
	struct sbuf title = { 0 };
	char *command;

	/* Booting the entry through submenus makes grub execute the submenu bodies. */
	for (ev = first; ev != last; ev = ev->next) {
		if (!is_menu_definition(ev) && !command_is(ev, "setparams")) {
			plan->why = "the previous boot went through a menu we cannot reproduce";
			return false;
		}
		plan_edit(plan, ev)->skip = true;
	}

	sbuf_append(&title, "setparams ", 10);
	sbuf_append(&title, entry->title? entry->title : "", entry->title? strlen(entry->title) : 0);
	command = sbuf_take(&title);
	plan_set_string(plan, last, command);
	free(command);
	return true;
}

bool
grub_predict_default_boot(tpm_event_t *event_log, const tpm_event_t *stop_event,
		tpm_event_log_rehash_ctx_t *ctx)
{
	tpm_event_t *ev, *config = NULL, *first_definition = NULL;
	tpm_event_t *first_setparams = NULL, *last_setparams = NULL, *linux_ev = NULL;
	struct grub_entries entries = { 0 };
	struct grub_plan plan = { 0 };
	const grub_entry_t *entry;
	char *cfg = NULL, *env = NULL, *env_path = NULL;
	bool ok = false;

	for (ev = event_log; ev && !linux_ev; ev = ev->next) {
		if (ev == stop_event) {
			debug("grub: processing stops before a kernel is started\n");
			return true;
		}

		if (is_grub_file(ev) && !first_definition && path_ends_with(ev->__parsed->grub_file.path, "/grub.cfg"))
			config = ev;
		else if (is_menu_definition(ev) && !first_definition)
			first_definition = ev;
		else if (command_is(ev, "setparams")) {
			if (!first_setparams)
				first_setparams = ev;
			last_setparams = ev;
		} else if (is_grub_command(ev, GRUB_EVENT_COMMAND_LINUX))
			linux_ev = ev;
	}

	if (!linux_ev || !config || !first_definition || !first_setparams) {
		debug("grub: event log does not show a menu entry being booted\n");
		return true;
	}

	if (!(cfg = read_text_file(config->__parsed->grub_file.path))) {
		debug("grub: unable to read %s, not predicting the menu entry\n", config->__parsed->grub_file.path);
		return true;
	}

	{
		const char *path = config->__parsed->grub_file.path;
		size_t dirlen = strrchr(path, '/') - path;

		env_path = malloc(dirlen + sizeof("/grubenv"));
		sprintf(env_path, "%.*s/grubenv", (int) dirlen, path);
		env = read_text_file(env_path);
	}

	if (!grub_parse_entries(cfg, &entries)) {
		plan.why = "unable to parse grub.cfg";
		goto out;
	}

	entry = grub_select_default_entry(cfg, env? env : "", &entries, &plan.why);
	if (entry == NULL)
		goto out;

	if (!plan_menu_definitions(&plan, first_definition, first_setparams, &entries, entry)
	 || !plan_navigation(&plan, first_setparams, last_setparams, entry)
	 || !plan_entry_body(&plan, last_setparams, entry, ctx))
		goto out;

	debug("grub: predicting boot of default menu entry \"%s\"\n", entry->title);
	plan_apply(&plan);
	ok = true;

out:
	if (!ok && plan.why) {
		warning("Unable to predict the grub boot flow from %s: %s\n",
				config->__parsed->grub_file.path, plan.why);
		warning("The values for the next boot may be wrong if the kernel or grub.cfg changed\n");
		drop_string(&ctx->grub_cmdline);
		drop_string(&ctx->grub_kernel_path);
		ctx->grub_kernel_event = NULL;
	}

	plan_destroy(&plan);
	grub_entries_free(&entries);
	free(cfg);
	free(env);
	free(env_path);
	return ok;
}
