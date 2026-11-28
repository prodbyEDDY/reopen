import React from 'react';
import {
  Play,
  Headphones,
  Send,
  Gamepad2,
  Tv,
  Camera,
  Globe,
  MessageCircle,
  Music,
  Sparkles,
  Code,
  Newspaper,
  Briefcase,
  Shield,
  Radio,
  BookOpen,
} from 'lucide-react';

const ICON_MAP: Record<string, React.ComponentType<{ size?: number; strokeWidth?: number }>> = {
  play: Play,
  headphones: Headphones,
  send: Send,
  'gamepad-2': Gamepad2,
  tv: Tv,
  camera: Camera,
  globe: Globe,
  'message-circle': MessageCircle,
  music: Music,
  sparkles: Sparkles,
  code: Code,
  newspaper: Newspaper,
  briefcase: Briefcase,
  shield: Shield,
  radio: Radio,
  'book-open': BookOpen,
};

interface ServiceIconProps {
  name: string;
  size?: number;
}

export const ServiceIcon: React.FC<ServiceIconProps> = ({ name, size = 14 }) => {
  const Icon = ICON_MAP[name] ?? Globe;
  return <Icon size={size} strokeWidth={1.5} aria-hidden="true" />;
};
