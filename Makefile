.PHONY: demo test clean
export PYTHONPATH := src
demo:
	python -m auditlake demo
	python -m auditlake verify
	@echo "Open out/report.html in a browser"
test:
	python -m unittest discover -s tests -v
clean:
	rm -rf out samples
