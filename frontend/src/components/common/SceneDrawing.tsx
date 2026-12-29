import { drawScene, type ActionState, type Scene } from './actionScenes';

export default function SceneDrawing({ scene, state }: { scene: Scene; state?: ActionState }) {
  // El SVG se construye exclusivamente con geometría local. Ninguna respuesta de API
  // ni etiqueta de la interfaz se interpola en el marcado.
  return <svg aria-hidden="true" focusable="false"
    viewBox={scene === 'fibot' ? '96 10 288 270' : '0 0 480 308'}
    fill="none" stroke="var(--line)" strokeWidth="1.35" strokeLinecap="round" strokeLinejoin="round"
    dangerouslySetInnerHTML={{ __html: drawScene(scene, state) }} />;
}
