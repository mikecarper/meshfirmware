import { circleMarker, map, tileLayer } from 'leaflet';
import 'leaflet/dist/leaflet.css';

export function createNodeLocationMap(container, { center, approximate, onPick, onTileError }) {
  const initial = center || approximate || { lat:20, lon:0 };
  const view = map(container, { scrollWheelZoom:false })
    .setView([initial.lat, initial.lon], center ? 13 : approximate ? 10 : 2);
  tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
    maxZoom:19,
    referrerPolicy:'origin',
    attribution:'&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap contributors</a>',
  }).once('tileerror', onTileError).addTo(view);

  let marker;
  const showPoint = point => {
    if (!marker) marker = circleMarker([point.lat, point.lon], { radius:7, color:'#087e79', fillOpacity:1, interactive:false }).addTo(view);
    else marker.setLatLng([point.lat, point.lon]);
  };
  const pick = location => {
    const point = { lat:location.lat, lon:location.wrap().lng };
    showPoint(point);
    onPick(point);
  };
  if (center) showPoint(center);
  view.on('click', event => pick(event.latlng));
  return {
    resize: () => view.invalidateSize(),
    useCenter: () => pick(view.getCenter()),
  };
}
