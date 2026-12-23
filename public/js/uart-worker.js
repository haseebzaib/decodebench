// The search takes a moment, so it runs beside the page and never blocks it
import { decodeUart } from './uart-report.js';
onmessage = e => { const { id, input, rate, rx, as } = e.data; postMessage({ id, result: decodeUart(input, rate, rx, as) }); };
