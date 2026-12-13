# frozen_string_literal: true

# The degradation ladder, proven against a real HTTP server standing in for
# the Rust core: live -> last good with declared age -> declared offline ->
# clear unavailable error. Simulated state never appears on this path.

require 'json'
require 'minitest/autorun'
require 'socket'
require 'tmpdir'
require_relative '../core_adapter'

class DegradationLadderTest < Minitest::Test
  ENV_KEYS = %w[
    NEXO_CORE_STATE_URL NEXO_UI_STATE_PATH NEXO_UI_SQLITE_PATH
    NEXO_CORE_TIMEOUT_MS NEXO_CORE_STALE_MAX_SECONDS
    NEXO_CORE_CIRCUIT_FAILURES NEXO_CORE_CIRCUIT_COOLDOWN_SECONDS
    NEXO_JULIA_OBSERVATION_PATH NEXO_JULIA_OBSERVATION_DIR
  ].freeze

  CORE_PAYLOAD = {
    'system_status' => 'operational',
    'peers_count' => 4,
    'relay_status' => 'offline',
    'network_mode' => 'hybrid',
    'mesh_status' => 'stable',
    'ai_last_insight' => 'No anomaly patterns observed in this window.',
    'recent_event_hash' => 'abc123',
    'last_sync' => 1_700_000_000_000,
    'last_event_hash' => 'abc123',
    'event_type' => 'system_event:approved',
    'event_timestamp' => 1_700_000_000_000,
    'event_origin' => 'core_engine',
    'event_channel' => 'system',
    'chat_send_available' => false,
    'chat_send_mode' => 'core_unavailable',
    'chat_send_reason' => 'network_feature_disabled',
    'write_status' => 'read_only',
    'audit_chain_status' => 'verified',
    'audit_chain_checked_records' => 12,
    'audit_chain_last_record_hash' => 'abc123',
    'audit_chain_error' => '',
    'state_schema' => 'nexo/state',
    'state_schema_version' => '1',
    'timestamp' => 1_700_000_000_001,
    'recent_events' => [],
    'recent_ai_insights' => [
      { 'kind' => 'observation', 'summary' => 'core insight text',
        'timestamp' => 1_700_000_000_000, 'origin' => 'core_engine', 'level' => 'info' },
    ],
    'recent_chat_messages' => [],
    'recent_flow' => [],
  }.freeze

  def setup
    @saved_env = ENV_KEYS.to_h { |key| [key, ENV[key]] }
    @tmp = Dir.mktmpdir
    ENV['NEXO_UI_STATE_PATH'] = File.join(@tmp, 'missing.json')
    ENV['NEXO_UI_SQLITE_PATH'] = File.join(@tmp, 'missing.db')
    ENV['NEXO_JULIA_OBSERVATION_DIR'] = File.join(@tmp, 'no-observations')
    ENV.delete('NEXO_JULIA_OBSERVATION_PATH')
    ENV.delete('NEXO_CORE_TIMEOUT_MS')
    ENV.delete('NEXO_CORE_STALE_MAX_SECONDS')
    ENV.delete('NEXO_CORE_CIRCUIT_FAILURES')
    ENV.delete('NEXO_CORE_CIRCUIT_COOLDOWN_SECONDS')
    CoreAdapter.reset_runtime_state!
    @servers = []
  end

  def teardown
    @servers.each { |server| server[:thread]&.kill; server[:socket].close rescue nil }
    @saved_env.each { |key, value| value.nil? ? ENV.delete(key) : ENV[key] = value }
    CoreAdapter.reset_runtime_state!
  end

  # Minimal real HTTP server. handler: ->(request_count) { [status, body, sleep_seconds] }
  def start_core(&handler)
    socket = TCPServer.new('127.0.0.1', 0)
    port = socket.addr[1]
    counter = { count: 0 }
    thread = Thread.new do
      loop do
        client = socket.accept
        counter[:count] += 1
        request = +''
        request << client.gets.to_s while !request.end_with?("\r\n\r\n") && !client.eof?
        status, body, delay = handler.call(counter[:count])
        sleep(delay) if delay
        client.write("HTTP/1.1 #{status} X\r\nContent-Type: application/json\r\n" \
                     "Content-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
        client.close
      end
    rescue IOError, Errno::EBADF
      nil
    end
    server = { socket: socket, thread: thread, counter: counter,
               url: "http://127.0.0.1:#{port}/api/state" }
    @servers << server
    ENV['NEXO_CORE_STATE_URL'] = server[:url]
    server
  end

  def stop_core(server)
    server[:thread].kill
    server[:socket].close
    @servers.delete(server)
  end

  def test_live_core_over_real_http_declares_origin_age_and_provenance
    server = start_core { [200, JSON.generate(CORE_PAYLOAD), nil] }

    state, data_source, source_type, status, meta = CoreAdapter.build_state

    assert_equal('real', data_source)
    assert_equal('core', source_type)
    assert_equal('ok', status)
    assert_equal('live', meta[:degradation_level])
    assert_equal(server[:url], meta[:origin])
    assert_operator(meta[:age_seconds], :>=, 0)
    assert_operator(meta[:age_seconds], :<, 5)
    assert_nil(meta[:core_error])
    # Core-verbatim fields survive the capa, including audit chain + schema.
    assert_equal(4, state[:peers_count])
    assert_equal('verified', state[:audit_chain_status])
    assert_equal(12, state[:audit_chain_checked_records])
    assert_equal('nexo/state', state[:state_schema])
    assert_equal('core insight text', state[:recent_ai_insights].first[:text])
    # Every datum carries origin + age.
    state.each_key do |key|
      assert(meta[:provenance].key?(key), "missing provenance for #{key}")
    end
    assert_equal(server[:url], meta[:provenance][:peers_count][:origin])
    assert_equal(meta[:age_seconds], meta[:provenance][:peers_count][:age_seconds])
  end

  def test_dead_core_serves_last_good_with_declared_age_not_simulated
    server = start_core { [200, JSON.generate(CORE_PAYLOAD), nil] }
    t0 = Time.now.utc
    CoreAdapter.build_state(now: t0)
    stop_core(server)

    state, data_source, source_type, _status, meta = CoreAdapter.build_state(now: t0 + 42)

    assert_equal('real_stale', data_source)
    assert_equal('core_stale', source_type)
    assert_equal('stale_last_good', meta[:degradation_level])
    assert_in_delta(42.0, meta[:age_seconds], 0.001)
    assert_equal(server[:url], meta[:origin])
    assert_includes(meta[:core_error], 'core_request_error')
    assert_equal(4, state[:peers_count]) # the real last value, aged 42s
    assert_in_delta(42.0, meta[:provenance][:peers_count][:age_seconds], 0.001)
    # Stale must not claim writability.
    assert_equal(false, state[:chat_send_available])
    assert_equal('read_only', state[:write_status])
  end

  def test_stale_expired_becomes_clear_unavailable_never_simulated
    server = start_core { [200, JSON.generate(CORE_PAYLOAD), nil] }
    t0 = Time.now.utc
    CoreAdapter.build_state(now: t0)
    stop_core(server)

    state, data_source, source_type, _status, meta = CoreAdapter.build_state(now: t0 + 301)

    assert_equal('unavailable', data_source)
    assert_equal('unavailable', source_type)
    assert_equal('unavailable', meta[:degradation_level])
    assert_includes(meta[:error], 'core unreachable')
    assert_nil(meta[:age_seconds])
    assert_nil(state[:peers_count])
    assert_nil(state[:recent_event_hash])
    assert_equal('unknown', state[:system_status])
    assert_equal([], state[:recent_events])
  end

  def test_core_never_seen_is_unavailable_not_simulated
    socket = TCPServer.new('127.0.0.1', 0)
    port = socket.addr[1]
    socket.close
    ENV['NEXO_CORE_STATE_URL'] = "http://127.0.0.1:#{port}/api/state"

    state, data_source, _source_type, _status, meta = CoreAdapter.build_state

    assert_equal('unavailable', data_source)
    assert_includes(meta[:error], 'core unreachable')
    assert_nil(state[:peers_count])
  end

  def test_offline_file_is_declared_degraded_with_file_age
    ENV['NEXO_CORE_STATE_URL'] = ''
    path = File.join(@tmp, 'state.json')
    File.write(path, JSON.generate({ 'system_status' => 'from_file', 'peers_count' => 2 }))
    past = Time.now - 120
    File.utime(past, past, path)
    ENV['NEXO_UI_STATE_PATH'] = path

    state, data_source, source_type, _status, meta = CoreAdapter.build_state

    assert_equal('degraded_offline', data_source)
    assert_equal('file', source_type)
    assert_equal('degraded_offline', meta[:degradation_level])
    assert_equal("file:#{path}", meta[:origin])
    assert_in_delta(120.0, meta[:age_seconds], 5.0)
    assert_equal(2, state[:peers_count])
    assert_equal([], state[:recent_events]) # nothing invented to fill gaps
    assert_equal('read_only', state[:write_status])
  end

  def test_circuit_breaker_stops_hammering_dead_core
    server = start_core { [500, JSON.generate({ 'error' => 'boom' }), nil] }
    ENV['NEXO_CORE_CIRCUIT_FAILURES'] = '2'
    ENV['NEXO_CORE_CIRCUIT_COOLDOWN_SECONDS'] = '60'

    2.times { CoreAdapter.build_state }
    _state, _ds, _st, status, meta = CoreAdapter.build_state

    assert_equal(2, server[:counter][:count]) # third call never hit the wire
    assert_includes(status, 'core_circuit_open')
    assert_includes(meta[:core_error], 'core_circuit_open')
  end

  def test_timeout_bounds_wait_on_hung_core
    start_core { [200, JSON.generate(CORE_PAYLOAD), 2] }
    ENV['NEXO_CORE_TIMEOUT_MS'] = '200'

    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    _state, data_source, _st, _status, meta = CoreAdapter.build_state
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started

    assert_equal('unavailable', data_source)
    assert_operator(elapsed, :<, 1.5)
    assert_includes(meta[:core_error], 'core_request_error')
  end

  def test_invalid_timeout_config_is_declared_not_silently_defaulted
    start_core { [200, JSON.generate(CORE_PAYLOAD), nil] }
    ENV['NEXO_CORE_TIMEOUT_MS'] = 'abc'

    _state, data_source, _st, status, _meta = CoreAdapter.build_state

    assert_equal('unavailable', data_source)
    assert_equal('core_timeout_config_invalid', status)
  end

  def test_garbage_200_is_not_real_state
    start_core { [200, JSON.generate({ 'hello' => 'world' }), nil] }

    _state, data_source, _st, status, _meta = CoreAdapter.build_state

    assert_equal('unavailable', data_source)
    assert_equal('core_invalid_payload', status)
  end
end
