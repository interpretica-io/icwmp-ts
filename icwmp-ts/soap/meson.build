# Copyright (C) 2026 Interpretica Unipessoal Lda
tests = [ 'ns_prefix', 'spv_lists', 'cdu_ops', 'malformed' ]
foreach test : tests
    test_exe = test
    test_c = test + '.c'
    package_tests_c += [ test_c ]
    executable(test_exe, test_c, install: true, install_dir: package_dir,
               dependencies: test_deps)
endforeach
install_data(['package.xml'], install_dir: package_dir)
