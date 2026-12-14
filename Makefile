SLIDE_DIR := docs/presentation
MARP := bunx --package @marp-team/marp-cli@4.5.1 marp

.PHONY: slides
slides:
	$(MARP) $(SLIDE_DIR)/*.md

.PHONY: final-slides
final-slides:
	$(MARP) $(SLIDE_DIR)/final.md

.PHONY: report
report:
	cd docs/report && latexmk -pdf -interaction=nonstopmode main.tex

.PHONY: demo release
.PHONY: dashboard dashboard-run
dashboard:
	mkdir -p runs
	docker compose up -d --build --wait dashboard

dashboard-run:
	docker compose exec -T dashboard python -m demo run --source archive:partial-3
demo:
	bash scripts/demo.sh

release:
	bash scripts/release.sh
