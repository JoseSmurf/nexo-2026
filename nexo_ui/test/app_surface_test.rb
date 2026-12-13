# frozen_string_literal: true

ENV['RACK_ENV'] = 'test'
ENV['NEXO_CORE_STATE_URL'] = ''
ENV['NEXO_UI_STATE_PATH'] = File.join(Dir.pwd, 'tmp', 'missing_nexo_ui_state.json')
ENV['NEXO_UI_SQLITE_PATH'] = File.join(Dir.pwd, 'tmp', 'missing_nexo_ui_state.db')

require 'json'
require 'minitest/autorun'
require 'rack/mock'
require_relative '../app'

class AppSurfaceTest < Minitest::Test
  def setup
    CoreAdapter.reset_runtime_state!
  end

  def request(path)
    Rack::MockRequest.new(Sinatra::Application).get(path)
  end

  def test_root_surface_keeps_core_first_hierarchy_and_non_claims
    response = request('/')

    assert_equal(200, response.status)
    body = response.body

    assert_includes(body, 'Primary/Core Surface')
    assert_includes(body, 'Final Decision (Primary)')
    assert_includes(body, 'Secondary/Context Surface')
    assert_includes(body, 'Not runtime authority')
    assert_includes(body, 'Not global truth')
    assert_includes(body, 'Not automatic sync decision')
    # No core and no last-good/offline state: the surface says so plainly
    # instead of dressing simulated state as real.
    assert_includes(body, 'core unavailable — no state to show')
    assert_includes(body, 'degradation:')
    assert_includes(body, 'unavailable')
  end

  def test_status_payload_contains_contract_keys_used_by_v0_surface
    response = request('/api/status')

    # Dead/absent core with nothing honest to show is a declared 503,
    # still carrying the ladder payload (never simulated state).
    assert_equal(503, response.status)
    payload = JSON.parse(response.body)
    state = payload.fetch('state')

    assert_kind_of(Hash, state)
    assert_equal('unavailable', payload.fetch('data_source'))
    assert_equal('unavailable', payload.fetch('source_type'))
    assert_equal('unavailable', payload.fetch('degradation_level'))
    assert_includes(payload.fetch('error'), 'core unreachable')
    assert_nil(payload['age_seconds'])
    assert_nil(state['peers_count'])
    assert_nil(state['recent_event_hash'])
    assert_equal('unknown', state['system_status'])
    assert(payload.fetch('provenance').key?('peers_count'))
    %w[
      system_status
      event_type
      last_event_hash
      recent_event_hash
      latest_change_kind
      latest_change_summary
      latest_change_origin
      latest_change_timestamp
    ].each do |key|
      assert(state.key?(key), "missing state key: #{key}")
    end
  end
end


class AppDegradationSurfaceTest < Minitest::Test
  def setup
    CoreAdapter.reset_runtime_state!
    @mock = Rack::MockRequest.new(Sinatra::Application)
    @mock.get('/') # leave demo mode, back to live ladder
  end

  def test_health_is_503_unavailable_when_core_dead_and_nothing_to_show
    response = @mock.get('/api/health')
    assert_equal(503, response.status)
    payload = JSON.parse(response.body)
    assert_equal('unavailable', payload.fetch('ui_status'))
    assert_equal('unavailable', payload.fetch('degradation_level'))
    assert_includes(payload.fetch('integrity_message'), 'core unreachable')
  end

  def test_simulate_is_labelled_simulated_and_outside_live_path
    response = @mock.post('/api/simulate', 'CONTENT_TYPE' => 'application/json',
                          input: JSON.generate({ 'action' => 'event' }))
    assert_equal(200, response.status)
    payload = JSON.parse(response.body)
    assert_equal('fallback_simulated', payload.fetch('data_source'))
    assert_equal('demo', payload.fetch('source_type'))
    assert_equal('simulated', payload.fetch('degradation_level'))
    assert_equal('ui_simulator', payload.fetch('origin'))
    assert_equal('ui_simulator', payload.fetch('provenance').fetch('peers_count').fetch('origin'))
  ensure
    @mock.get('/')
  end

  def test_chat_send_with_dead_core_is_clear_error_not_simulated_success
    response = @mock.post('/api/chat/send', 'CONTENT_TYPE' => 'application/json',
                          'REMOTE_ADDR' => '127.0.0.1',
                          input: JSON.generate({ 'text' => 'hello' }))
    assert_equal(503, response.status)
    payload = JSON.parse(response.body)
    assert_equal('core_unreachable', payload.fetch('error'))
    assert_equal(false, payload.fetch('chat_send_available'))
  end
end
