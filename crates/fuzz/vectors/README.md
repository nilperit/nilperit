# Test vectors of format.md

Each file holds one code block of Appendix A of `docs/format.md`: the hexadecimal text without spaces, or for A.9.1 the recovery phrase. The test `format_vectors` checks that each block of the appendix is the same as its file, and that no block is without a file.

Other software than the Rust code made the vectors (see the start of Appendix A). A test of the code that uses a vector reads it from here. A change of a vector changes `format.md` and the file in the same pull request.

Some vectors are pending: the code does not implement them yet (see `docs/pre-v1.md` and `docs/roadmap.md`). The file is still checked against the document.
