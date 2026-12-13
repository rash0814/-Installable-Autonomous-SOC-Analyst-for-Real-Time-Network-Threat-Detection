
import { useEffect, useState } from 'react';

import {
  Activity,
  Search,
  RefreshCw,
  X,
  Network,
  ArrowRight,
  BrainCircuit,
} from 'lucide-react';

import {
  getLivePackets,
  getTrafficStatus,
  getMLResults,
} from '../services/api';

import '../styles/LiveTraffic.css';

export default function LiveTraffic() {
  // --------------------------------------------------
  // LIVE NETWORK TRAFFIC STATE
  // --------------------------------------------------

  const [packets, setPackets] = useState([]);
  const [status, setStatus] = useState(null);

  const [search, setSearch] = useState('');
  const [protocol, setProtocol] = useState('ALL');

  const [selectedPacket, setSelectedPacket] = useState(null);

  const [error, setError] = useState('');
  const [lastUpdated, setLastUpdated] = useState(null);

  // --------------------------------------------------
  // MACHINE LEARNING STATE
  // --------------------------------------------------

  const [mlResults, setMLResults] = useState([]);
  const [mlError, setMLError] = useState('');

  const [mlFilter, setMLFilter] = useState('ALL');
  const [mlUpdated, setMLUpdated] = useState(null);

  // --------------------------------------------------
  // LIVE DATA FETCHING
  // --------------------------------------------------

  useEffect(() => {
    let active = true;
    let busy = false;

    const fetchData = async () => {
      if (busy) return;

      busy = true;

      // Fetch live packets and monitoring status
      try {
        const [packetData, statusData] = await Promise.all([
          getLivePackets(100),
          getTrafficStatus(),
        ]);

        if (active) {
          setPackets(packetData.packets || []);
          setStatus(statusData);
          setError('');
          setLastUpdated(new Date());
        }
      } catch {
        if (active) {
          setError(
            'Unable to retrieve live network packets.'
          );
        }
      }

      // Fetch genuine Random Forest predictions
      try {
        const mlData = await getMLResults(100);

        if (active) {
          setMLResults(mlData.results || []);
          setMLError('');
          setMLUpdated(new Date());
        }
      } catch {
        if (active) {
          setMLError(
            'Unable to retrieve ML predictions.'
          );
        }
      } finally {
        busy = false;
      }
    };

    fetchData();

    // Auto-refresh every 2 seconds
    const interval = setInterval(fetchData, 2000);

    return () => {
      active = false;
      clearInterval(interval);
    };
  }, []);

  // --------------------------------------------------
  // PACKET FILTERING
  // --------------------------------------------------

  const filteredPackets = packets.filter((packet) => {
    const matchesProtocol =
      protocol === 'ALL' ||
      packet.protocol === protocol;

    const query = search.trim().toLowerCase();

    const matchesSearch =
      !query ||
      [
        packet.source_ip,
        packet.destination_ip,
        packet.source_port,
        packet.destination_port,
        packet.protocol,
      ].some((value) =>
        String(value ?? '')
          .toLowerCase()
          .includes(query)
      );

    return matchesProtocol && matchesSearch;
  });

  // --------------------------------------------------
  // MACHINE LEARNING FILTERING
  // --------------------------------------------------

  const filteredMLResults = mlResults.filter(
    (result) =>
      mlFilter === 'ALL' ||
      result.label === mlFilter
  );

  // --------------------------------------------------
  // FORMAT HELPERS
  // --------------------------------------------------

  const formatTime = (timestamp) => {
    if (!timestamp) return '-';

    const date = new Date(timestamp);

    return Number.isNaN(date.getTime())
      ? timestamp
      : date.toLocaleTimeString();
  };

  const formatProbability = (value) => {
    if (
      value === null ||
      value === undefined ||
      value === ''
    ) {
      return '-';
    }

    const number = Number(value);

    return Number.isFinite(number)
      ? `${(number * 100).toFixed(2)}%`
      : '-';
  };

  // --------------------------------------------------
  // FRONTEND
  // --------------------------------------------------

  return (
    <div className="soc-page">

      {/* PAGE HEADER */}

      <header className="soc-page-header">
        <div>
          <p className="soc-eyebrow">
            NETWORK OPERATIONS
          </p>

          <h1>Live Network Traffic</h1>

          <p>
            Inspect captured packets and AI-assisted
            network flow classifications
          </p>
        </div>
      </header>

      {/* --------------------------------------------------
          NETWORK SUMMARY
      -------------------------------------------------- */}

      <section className="traffic-summary">

        <div>
          <Activity size={22} color="#38bdf8" />

          <span>Capture Status</span>

          <strong>
            {status?.running ? 'ACTIVE' : 'STOPPED'}
          </strong>
        </div>

        <div>
          <Network size={22} color="#a78bfa" />

          <span>Stored Packets</span>

          <strong>
            {status?.stored_packets ?? 0}
          </strong>
        </div>

        <div>
          <RefreshCw size={22} color="#34d399" />

          <span>Last Updated</span>

          <strong>
            {lastUpdated
              ? lastUpdated.toLocaleTimeString()
              : 'Waiting'}
          </strong>
        </div>

      </section>

      {error && (
        <div
          className="overview-error"
          role="alert"
        >
          {error}
        </div>
      )}

      {/* --------------------------------------------------
          LIVE MACHINE LEARNING THREAT ANALYSIS
      -------------------------------------------------- */}

      <section className="ml-panel">

        <div className="ml-panel-header">

          <div>
            <div className="ml-heading">
              <BrainCircuit
                size={23}
                color="#a78bfa"
              />

              <h2>Live ML Threat Analysis</h2>
            </div>

            <p>
              Random Forest network flow classification
              (provisional predictions)
            </p>
          </div>

          <div className="ml-panel-actions">

            <span className="ml-model-tag">
              Random Forest
            </span>

            <select
              value={mlFilter}
              onChange={(event) =>
                setMLFilter(event.target.value)
              }
              aria-label="Filter ML predictions"
            >
              <option value="ALL">
                All Predictions
              </option>

              <option value="BENIGN">
                Benign
              </option>

              <option value="ATTACK">
                Attack
              </option>
            </select>

          </div>

        </div>

        {/* ML ERROR */}

        {mlError && (
          <div
            className="overview-error"
            role="alert"
          >
            {mlError}
          </div>
        )}

        {/* --------------------------------------------------
            ML PREDICTIONS TABLE
        -------------------------------------------------- */}

        <div className="traffic-table-scroll">

          <table className="traffic-table">

            <thead>
              <tr>
                <th>TIME</th>
                <th>SOURCE IP</th>
                <th>DESTINATION IP</th>
                <th>DST PORT</th>
                <th>PROTOCOL</th>
                <th>INTERFACE</th>
                <th>PREDICTION</th>
                <th>ATTACK PROBABILITY</th>
              </tr>
            </thead>

            <tbody>

              {filteredMLResults.length === 0 ? (

                <tr>
                  <td
                    colSpan="8"
                    className="traffic-empty"
                  >
                    {mlError
                      ? 'ML results are unavailable.'
                      : mlResults.length === 0
                        ? 'Waiting for completed network flows...'
                        : 'No predictions match the selected filter.'}
                  </td>
                </tr>

              ) : (

                filteredMLResults.map((result, index) => (

                  <tr
                    key={[
                      result.timestamp,
                      result.source_ip,
                      result.source_port,
                      result.destination_ip,
                      result.destination_port,
                      index,
                    ].join('-')}
                  >

                    <td>
                      {formatTime(result.timestamp)}
                    </td>

                    <td>
                      {result.source_ip}
                    </td>

                    <td>
                      {result.destination_ip}
                    </td>

                    <td>
                      {result.destination_port ?? '-'}
                    </td>

                    <td>
                      {result.protocol}
                    </td>

                    <td>
                      <span className="ml-interface">
                        {result.interface}
                      </span>
                    </td>

                    <td>
                      <span
                        className={
                          result.label === 'ATTACK'
                            ? 'ml-label ml-label-attack'
                            : 'ml-label ml-label-benign'
                        }
                      >
                        {result.label}
                      </span>
                    </td>

                    <td>
                      <span
                        className={
                          result.label === 'ATTACK'
                            ? 'ml-red'
                            : 'ml-green'
                        }
                      >
                        {formatProbability(
                          result.attack_probability
                        )}
                      </span>
                    </td>

                  </tr>

                ))

              )}

            </tbody>

          </table>

        </div>

        {/* ML FOOTER */}

        <div className="ml-panel-footer">

          <span>
            Showing {filteredMLResults.length} of{' '}
            {mlResults.length} recent predictions
          </span>

          <span>
            Last refreshed:{' '}
            {mlUpdated
              ? mlUpdated.toLocaleTimeString()
              : 'Waiting'}
          </span>

        </div>

        {/* ML DISCLAIMER */}

        <p className="ml-disclaimer">
          Predictions are provisional. Live feature
          compatibility with CICIDS2017 has not yet been
          validated. An ATTACK prediction is not a
          confirmed security incident.
        </p>

      </section>

      {/* --------------------------------------------------
          CAPTURED NETWORK PACKETS
      -------------------------------------------------- */}

      <section className="traffic-table-panel">

        <div className="traffic-toolbar">

          <div>
            <h2>
              Captured Network Packets
            </h2>

            <p>
              Showing {filteredPackets.length} of{' '}
              {packets.length} recent packets
            </p>
          </div>

          {/* PACKET FILTERS */}

          <div className="traffic-filters">

            <div className="traffic-search">

              <Search size={17} />

              <input
                type="text"
                placeholder="Search IP, port, protocol..."
                value={search}
                onChange={(event) =>
                  setSearch(event.target.value)
                }
              />

            </div>

            <select
              value={protocol}
              onChange={(event) =>
                setProtocol(event.target.value)
              }
            >
              <option value="ALL">
                All Protocols
              </option>

              <option value="TCP">
                TCP
              </option>

              <option value="UDP">
                UDP
              </option>

              <option value="ICMP">
                ICMP
              </option>

              <option value="ARP">
                ARP
              </option>

              <option value="OTHER">
                Other
              </option>
            </select>

          </div>

        </div>

        {/* --------------------------------------------------
            CAPTURED PACKETS TABLE
        -------------------------------------------------- */}

        <div className="traffic-table-scroll">

          <table className="traffic-table">

            <thead>
              <tr>
                <th>TIME</th>
                <th>SOURCE IP</th>
                <th>DESTINATION IP</th>
                <th>PROTOCOL</th>
                <th>SRC PORT</th>
                <th>DST PORT</th>
                <th>SIZE</th>
                <th>DETAILS</th>
              </tr>
            </thead>

            <tbody>

              {filteredPackets.length === 0 ? (

                <tr>
                  <td
                    colSpan="8"
                    className="traffic-empty"
                  >
                    No packets match the current filters.
                  </td>
                </tr>

              ) : (

                filteredPackets.map((packet, index) => (

                  <tr
                    key={`${packet.timestamp}-${index}`}
                    onClick={() =>
                      setSelectedPacket(packet)
                    }
                    tabIndex={0}
                    onKeyDown={(event) => {
                      if (event.key === 'Enter') {
                        setSelectedPacket(packet);
                      }
                    }}
                  >

                    <td>
                      {formatTime(packet.timestamp)}
                    </td>

                    <td>
                      {packet.source_ip}
                    </td>

                    <td>
                      {packet.destination_ip}
                    </td>

                    <td>
                      <span
                        className={
                          `protocol-tag protocol-${packet.protocol?.toLowerCase()}`
                        }
                      >
                        {packet.protocol}
                      </span>
                    </td>

                    <td>
                      {packet.source_port ?? '-'}
                    </td>

                    <td>
                      {packet.destination_port ?? '-'}
                    </td>

                    <td>
                      {packet.size_bytes} B
                    </td>

                    <td>
                      <ArrowRight
                        size={17}
                        color="#38bdf8"
                      />
                    </td>

                  </tr>

                ))

              )}

            </tbody>

          </table>

        </div>

      </section>

      {/* --------------------------------------------------
          PACKET DETAILS MODAL
      -------------------------------------------------- */}

      {selectedPacket && (

        <div
          className="packet-modal-overlay"
          onClick={() =>
            setSelectedPacket(null)
          }
        >

          <div
            className="packet-modal"
            role="dialog"
            aria-modal="true"
            aria-label="Packet details"
            onClick={(event) =>
              event.stopPropagation()
            }
          >

            <div className="packet-modal-header">

              <div>
                <p>
                  NETWORK INVESTIGATION
                </p>

                <h2>
                  Packet Details
                </h2>
              </div>

              <button
                type="button"
                onClick={() =>
                  setSelectedPacket(null)
                }
                aria-label="Close packet details"
              >
                <X size={21} />
              </button>

            </div>

            <div className="packet-detail-list">

              {[
                [
                  'Timestamp',
                  selectedPacket.timestamp,
                ],
                [
                  'Source IP',
                  selectedPacket.source_ip,
                ],
                [
                  'Destination IP',
                  selectedPacket.destination_ip,
                ],
                [
                  'Source Port',
                  selectedPacket.source_port ?? '-',
                ],
                [
                  'Destination Port',
                  selectedPacket.destination_port ?? '-',
                ],
                [
                  'Protocol',
                  selectedPacket.protocol,
                ],
                [
                  'Packet Size',
                  `${selectedPacket.size_bytes} bytes`,
                ],
              ].map(([label, value]) => (

                <div key={label}>
                  <span>
                    {label}
                  </span>

                  <strong>
                    {value}
                  </strong>
                </div>

              ))}

            </div>

            <div className="packet-investigation-note">
              This view displays captured packet metadata.
              Threat classification requires additional
              detection analysis.
            </div>

          </div>

        </div>

      )}

    </div>
  );
}
