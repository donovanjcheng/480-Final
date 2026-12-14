MARP := bunx --package @marp-team/marp-cli@4.5.1 marp

.PHONY: all html pdf
all: html pdf

html: final.html
pdf: final.pdf

final.html: final.md Makefile
	$(MARP) $< -o $@

final.pdf: final.md Makefile
	$(MARP) --pdf $< -o $@
