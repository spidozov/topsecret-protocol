file(MAKE_DIRECTORY "${TEST_DIR}")

function(check_cli expected_exit expected_text)
    execute_process(
        COMMAND "${TSP}" ${ARGN}
        WORKING_DIRECTORY "${TEST_DIR}"
        TIMEOUT 2
        RESULT_VARIABLE result
        OUTPUT_VARIABLE output
        ERROR_VARIABLE error
    )
    if(NOT result STREQUAL "${expected_exit}")
        message(SEND_ERROR "tsp ${ARGN}: expected exit ${expected_exit}, got ${result}\n${output}${error}")
        return()
    endif()
    if(expected_exit EQUAL 0)
        set(diagnostic "${output}")
    else()
        set(diagnostic "${error}")
    endif()
    if(NOT diagnostic MATCHES "${expected_text}" OR output MATCHES "Execution Mode")
        message(SEND_ERROR "tsp ${ARGN}: expected '${expected_text}' without starting\n${output}${error}")
    endif()
endfunction()

check_cli(0 "Usage:" --help)
check_cli(0 "Usage:" -h)
check_cli(0 "Usage:" --config missing.json --help)
check_cli(2 "Unknown argument.*--typo" --listen=127.0.0.1:0 --typo)
check_cli(2 "Missing value.*--mode" --listen=127.0.0.1:0 --mode)
check_cli(2 "Missing value.*--mode" --mode --allow-private --listen=127.0.0.1:0)
check_cli(2 "Invalid mode.*client.*server" --listen=127.0.0.1:0 --mode=bad)
check_cli(2 "Missing value.*--config" --listen=127.0.0.1:0 --config=)
check_cli(2 "open config file.*missing.json" --listen=127.0.0.1:0 --config missing.json)

file(WRITE "${TEST_DIR}/truncated.json" "{\"listen_port\": 0, \"threads\": 2")
file(WRITE "${TEST_DIR}/nested.json" "{\"ignored\": [true, nope]}")
file(WRITE "${TEST_DIR}/trailing.json" "{} extra")
file(WRITE "${TEST_DIR}/array.json" "[]")
file(WRITE "${TEST_DIR}/mode.json" "{\"mode\": \"bad\"}")
file(WRITE "${TEST_DIR}/type.json" "{\"threads\": []}")

foreach(name IN ITEMS truncated nested trailing array)
    check_cli(2 "Invalid JSON.*${name}.json" --listen=127.0.0.1:0 "--config=${name}.json")
endforeach()
check_cli(2 "Invalid mode.*client.*server" --listen=127.0.0.1:0 -c mode.json)
check_cli(2 "type.json.*threads" --listen=127.0.0.1:0 -c type.json)

function(check_invalid_server_bind)
    file(WRITE "${TEST_DIR}/server-bind.json" "{\"mode\":\"server\",\"listen_ip\":\"not-an-ip\",\"listen_port\":0}")
    execute_process(COMMAND "${TSP}" --config server-bind.json WORKING_DIRECTORY "${TEST_DIR}"
        TIMEOUT 5 RESULT_VARIABLE result ERROR_VARIABLE error OUTPUT_VARIABLE output)
    if(NOT result STREQUAL "1" OR NOT error MATCHES "startup failed: Invalid IPv4 server listen address")
        message(SEND_ERROR "Invalid server bind: expected startup exit 1, got ${result}\n${output}${error}")
    endif()
endfunction()
check_invalid_server_bind()
